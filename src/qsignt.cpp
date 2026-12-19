// 用法:
//   ./qsignt --version-dir versions/54395 --port 8080
//
// 外部实现：命令行 + HTTP 服务 + 日志输出。
// 签名内核来自 qsigntcore 子模块，内核本身不输出任何日志。

#include "qsigntcore/qsigntcore.hpp"

#include "httplib.h"
#include "json.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

using json = nlohmann::json;

static std::vector<uint8_t> decode_body(const std::string &body) {
    std::vector<uint8_t> out(body.size() / 2);
    size_t n = 0;
    if (body.empty())
        return out;
    int rc = qsignt_hex_decode(body.c_str(), out.data(), out.size(), &n);
    if (rc != QSIGNT_OK)
        return {};
    out.resize(n);
    return out;
}

int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);

    std::string version_dir = "versions/example";
    std::string host = "0.0.0.0";
    std::string auth_token;
    int port = 8080;
    bool send_extra = false;

    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&](const char *d) -> std::string {
            return (i + 1 < argc) ? argv[++i] : d;
        };
        if (a == "--version-dir")
            version_dir = next(version_dir.c_str());
        else if (a == "--host")
            host = next("0.0.0.0");
        else if (a == "--port")
            port = atoi(next("8080").c_str());
        else if (a == "--token")
            auth_token = next("");
        else if (a == "--send-extra")
            send_extra = true;
        else if (a == "-h" || a == "--help") {
            printf(
                "用法:\n"
                "  %s [--version-dir <目录>] [--host 0.0.0.0] [--port 8080] [--token <token>] [--send-extra]\n"
                "\n"
                "  --version-dir  版本目录，内含 manifest.json 与 wrapper.node，默认 versions/example\n"
                "  --host         监听地址，默认 0.0.0.0\n"
                "  --port         监听端口，默认 8080\n"
                "  --token        非空则要求 Authorization: Bearer <token>\n"
                "  --send-extra   把 manifest 的 QUA 注入 init，让 sign 自己产出 extra\n",
                argv[0]);
            return 0;
        }
    }

    qsignt::Signer sg;
    std::string err;
    if (!sg.load(version_dir, send_extra, &err)) {
        fprintf(stderr, "[!] %s\n", err.c_str());
        return 1;
    }

    printf("[+] %s %s offset=0x%llx%s sign_bytes=%d\n", sg.name().c_str(), sg.version().c_str(),
           (unsigned long long)sg.offset(), sg.init_offset() ? " init=on" : "", sg.sign_bytes());

    // 自检：先签一次再挂 HTTP，快速失败。
    size_t sign_bytes = 0, extra_bytes = 0, token_bytes = 0;
    if (!sg.self_test(&sign_bytes, &extra_bytes, &token_bytes, &err)) {
        fprintf(stderr, "[!] %s\n", err.c_str());
        return 1;
    }
    printf("[+] 自检 sign=%zu字节 extra=%zu字节 token=%zu字节\n", sign_bytes, extra_bytes,
           token_bytes);

    httplib::Server srv;

    auto auth_ok = [&](const httplib::Request &req, httplib::Response &res) -> bool {
        if (auth_token.empty())
            return true;
        if (req.get_header_value("Authorization") == "Bearer " + auth_token)
            return true;
        res.status = 401;
        res.set_content(json{{"error", "unauthorized"}}.dump(), "application/json");
        return false;
    };

    srv.Get("/health", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(json{{"status", "ok"}, {"version", sg.version()}, {"calls", sg.call_count()}}.dump(),
                        "application/json");
    });

    // 盐巴接口
    srv.Post("/api/sign/sec-sign", [&](const httplib::Request &req, httplib::Response &res) {
        if (!auth_ok(req, res))
            return;
        json j;
        try {
            j = json::parse(req.body);
        } catch (const std::exception &ex) {
            res.status = 400;
            res.set_content(json{{"code", -1}, {"message", std::string("JSON 解析失败: ") + ex.what()},
                                 {"value", json::object()}}.dump(),
                            "application/json");
            return;
        }
        int seq = 0;
        if (j.contains("seq")) {
            if (j["seq"].is_number_integer())
                seq = j["seq"].get<int>();
            else if (j["seq"].is_string())
                seq = atoi(j["seq"].get<std::string>().c_str());
        }
        std::string cmd = j.value("command", std::string());
        std::string body = j.value("body", std::string());
        // uin：数字与字符串都收；缺省或空串交给内核按 "0" 处理。
        std::string uin;
        if (j.contains("uin")) {
            const auto &v = j["uin"];
            if (v.is_string())
                uin = v.get<std::string>();
            else if (v.is_number_unsigned())
                uin = std::to_string(v.get<uint64_t>());
            else if (v.is_number_integer())
                uin = std::to_string(v.get<int64_t>());
        }
        if (cmd.empty()) {
            res.status = 400;
            res.set_content(json{{"code", -1}, {"message", "缺少 command"}, {"value", json::object()}}.dump(),
                            "application/json");
            return;
        }
        std::string s, e, t;
        if (!sg.sign(cmd, seq, decode_body(body), &s, &e, &t, nullptr,
                     uin.empty() ? nullptr : uin.c_str(), &err)) {
            res.status = 500;
            res.set_content(json{{"code", -1}, {"message", "签名失败: " + err}, {"value", json::object()}}.dump(),
                            "application/json");
            return;
        }
        json out = {
            {"code", 0},
            {"message", ""},
            {"value", json{{"sec_sign", s}, {"sec_token", t}, {"sec_extra", e}}},
        };
        std::string qua = j.value("qua", std::string());
        if (!qua.empty() && !sg.qua().empty() && qua != sg.qua())
            out["warning"] = "qua 与当前版本不一致";
        res.set_content(out.dump(), "application/json");
    });

    printf("[+] %s 监听 %s:%d\n", sg.name().c_str(), host.c_str(), port);
    bool ok = srv.listen(host, port);
    if (!ok)
        fprintf(stderr, "[!] 端口 %d 监听失败\n", port);
    return ok ? 0 : 1;
}
