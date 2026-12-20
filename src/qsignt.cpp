// 用法:
//   ./qsignt --version-dir versions/54395 --port 8080
//
// 外部实现：命令行 + HTTP 服务 + 日志输出。
// 签名内核来自 qsigntcore 子模块，内核本身不输出任何日志。

#include "qsigntcore/qsigntcore.hpp"

#include "httplib.h"
#include "json.hpp"

#include <cctype>
#include <cerrno>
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

// manifest 的 version 形如 <version>-<build>，build 取最后一段。
static std::string build_of(const std::string &version) {
    auto dash = version.rfind('-');
    return dash == std::string::npos ? std::string() : version.substr(dash + 1);
}

// 版本段是否命中 build 号；前后不能粘着别的数字，
// 所以 <build>、<version>-<build>、整串 QUA 都算命中，只给 <version> 不算。
static bool build_hit(const std::string &req, const std::string &build) {
    if (build.empty())
        return false;
    size_t p = 0;
    while ((p = req.find(build, p)) != std::string::npos) {
        size_t e = p + build.size();
        bool left_ok = p == 0 || !std::isdigit((unsigned char)req[p - 1]);
        bool right_ok = e >= req.size() || !std::isdigit((unsigned char)req[e]);
        if (left_ok && right_ok)
            return true;
        p = e;
    }
    return false;
}

// V1 的 seq 是无符号数，atoi 会读成负数。
static int parse_seq(const json &j) {
    if (!j.contains("seq"))
        return 0;
    const auto &v = j["seq"];
    if (v.is_number_unsigned()) {
        uint64_t n = v.get<uint64_t>();
        return n > 0x7FFFFFFFull ? 0x7FFFFFFF : (int)n;
    }
    if (v.is_number_integer()) {
        int64_t n = v.get<int64_t>();
        if (n <= 0)
            return 0;
        return n > 0x7FFFFFFF ? 0x7FFFFFFF : (int)n;
    }
    if (v.is_string()) {
        const std::string s = v.get<std::string>();
        if (s.empty())
            return 0;
        char *end = nullptr;
        errno = 0;
        unsigned long long n = strtoull(s.c_str(), &end, 10);
        if (end == s.c_str() || errno == ERANGE)
            return 0;
        return n > 0x7FFFFFFFULL ? 0x7FFFFFFF : (int)n;
    }
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);

    std::string version_dir = "versions/example";
    std::string host = "0.0.0.0";
    std::string auth_token;
    int port = 8080;
    bool send_extra = false;
    bool compat_v1 = false;
    bool strict_v1 = false;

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
        else if (a == "--compat-v1")
            compat_v1 = true;
        else if (a == "--strict-v1")
            strict_v1 = true;
        else if (a == "-h" || a == "--help") {
            printf(
                "用法:\n"
                "  %s [--version-dir <目录>] [--host 0.0.0.0] [--port 8080] [--token <token>] [--send-extra] [--compat-v1] [--strict-v1]\n"
                "\n"
                "  --version-dir    版本目录，内含 manifest.json 与 wrapper.node，默认 versions/example\n"
                "  --host           监听地址，默认 0.0.0.0\n"
                "  --port           监听端口，默认 8080\n"
                "  --token          非空则要求 Authorization: Bearer <token>（只作用于 V2）\n"
                "  --send-extra     把 manifest 的 QUA 注入 init，让 sign 自己产出 extra\n"
                "  --compat-v1      启用 Lagrange V1 的 /api/sign 接口，该接口不校验 token\n"
                "  --strict-v1      V1 的 /api/sign/<版本> 要求 build 号命中 manifest 的 version，默认宽松放行\n",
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
        int seq = parse_seq(j);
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

    // Lagrange V1：POST /api/sign[/<版本>]，请求 {cmd,seq,src}，响应只有 value 三段，无 code 壳。
    // 不校验 token；版本段默认宽松，--strict-v1 才要求 build 命中。
    auto v1_sign = [&](const httplib::Request &req, httplib::Response &res, const std::string &ver) {
        if (!ver.empty() && strict_v1) {
            std::string build = build_of(sg.version());
            bool hit = build.empty() ? ver == sg.version() : build_hit(ver, build);
            if (!hit) {
                res.status = 400;
                res.set_content(json{{"error", "version mismatch"}, {"expect", sg.version()}}.dump(),
                                "application/json");
                return;
            }
        }
        json j;
        try {
            j = json::parse(req.body);
        } catch (const std::exception &ex) {
            res.status = 400;
            res.set_content(json{{"error", std::string("JSON 解析失败: ") + ex.what()}}.dump(),
                            "application/json");
            return;
        }
        std::string cmd = j.value("cmd", std::string());
        if (cmd.empty())
            cmd = j.value("command", std::string());
        if (cmd.empty()) {
            res.status = 400;
            res.set_content(json{{"error", "缺少 cmd"}}.dump(), "application/json");
            return;
        }
        std::string src = j.value("src", std::string());
        if (src.empty())
            src = j.value("body", std::string());
        std::vector<uint8_t> data = decode_body(src);
        if (!src.empty() && data.empty()) {
            res.status = 400;
            res.set_content(json{{"error", "src 不是合法十六进制"}}.dump(), "application/json");
            return;
        }
        // V1 没有 qua 与 uin：分别交给 manifest 与内核兜底。
        std::string s, e, t;
        if (!sg.sign(cmd, parse_seq(j), data, &s, &e, &t, nullptr, nullptr, &err)) {
            res.status = 500;
            res.set_content(json{{"error", "签名失败: " + err}}.dump(), "application/json");
            return;
        }
        res.set_content(json{{"value", json{{"sign", s}, {"token", t}, {"extra", e}}}}.dump(),
                        "application/json");
    };

    if (compat_v1) {
        srv.Post("/api/sign", [&](const httplib::Request &req, httplib::Response &res) {
            v1_sign(req, res, std::string());
        });
        srv.Post("/api/sign/", [&](const httplib::Request &req, httplib::Response &res) {
            v1_sign(req, res, std::string());
        });
        // 注册在 sec-sign 之后：httplib 按注册顺序匹配。
        srv.Post(R"(/api/sign/([^/]+)/?)", [&](const httplib::Request &req, httplib::Response &res) {
            v1_sign(req, res, req.matches[1]);
        });
        printf("[+] V1 兼容接口已启用：/api/sign%s，不校验 token\n",
               strict_v1 ? "（strict-v1）" : "");
    }

    printf("[+] %s 监听 %s:%d\n", sg.name().c_str(), host.c_str(), port);
    bool ok = srv.listen(host, port);
    if (!ok)
        fprintf(stderr, "[!] 端口 %d 监听失败\n", port);
    return ok ? 0 : 1;
}
