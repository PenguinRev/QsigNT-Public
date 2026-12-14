// 用法:
//   ./qsignt --version-dir versions/54395 --port 8080

#include "httplib.h"
#include "json.hpp"

// STD Libs

#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

// Outer libs

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#include <link.h>
#endif

// Others

#include <mutex>
#include <algorithm>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

using json = nlohmann::json;

// wrapper.node 在 dlopen 时需要这个符号
#ifdef _WIN32
extern "C" __declspec(dllexport) void qq_magic_napi_register(void *p) { (void)p; }
#else
extern "C" void qq_magic_napi_register(void *p) { (void)p; }
#endif

// 结果在 0x300 字节的缓冲，内部三段，每段长度写在各自的最后一个字节。
static const size_t BUF_SIZE = 0x300;
static const size_t TOKEN_DATA = 0x000, TOKEN_LEN = 0x0FF;
static const size_t EXTRA_DATA = 0x100, EXTRA_LEN = 0x1FF;
static const size_t SIGN_DATA = 0x200, SIGN_LEN = 0x2FF;

// 基础工具

static std::string read_file(const std::string &p)
{
    std::ifstream f(p, std::ios::binary);
    if (!f)
        return "";
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

static bool file_exists(const std::string &p)
{
#ifdef _WIN32
    DWORD a = GetFileAttributesA(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode);
#endif
}

static std::string dir_join(const std::string &a, const std::string &b)
{
    if (a.empty())
        return b;
    if (a.back() == '/' || a.back() == '\\')
        return a + b;
    return a + "/" + b;
}

static std::vector<uint8_t> from_hex(const std::string &s)
{
    std::vector<uint8_t> v;
    auto val = [](char c) -> int
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i + 1 < s.size(); i += 2)
    {
        int a = val(s[i]), b = val(s[i + 1]);
        if (a < 0 || b < 0)
            return {};
        v.push_back((uint8_t)((a << 4) | b));
    }
    return v;
}

// manifest

struct Manifest
{
    std::string name;
    std::string platform = "Linux";
    std::string version;
    std::string wrapper_file = "wrapper.node";
    std::string qua;
    std::string extra;
    uint64_t offset = 0;   // 签名函数 VA，必填
    uint64_t init_off = 0; // 上下文初始化函数 VA，可选，不过你敢在不init的版本上调用 sign() 吗？
    int sign_bytes = 0;
    bool verified = false;
    std::string dir;

    std::string wrapper_path() const { return dir_join(dir, wrapper_file); }
};

static bool load_manifest(const std::string &dir, Manifest *m, std::string *err)
{
    std::string p = dir_join(dir, "manifest.json");
    std::string txt = read_file(p);
    if (txt.empty())
    {
        if (err)
            *err = "读不到 " + p;
        return false;
    }

    json j;
    try
    {
        j = json::parse(txt);
    }
    catch (const std::exception &e)
    {
        if (err)
            *err = std::string("manifest 解析失败: ") + e.what();
        return false;
    }

    m->dir = dir;
    m->name = j.value("name", std::string());
    m->platform = j.value("platform", std::string("Linux"));
    m->version = j.value("version", std::string());
    m->wrapper_file = j.value("wrapper", std::string("wrapper.node"));
    m->qua = j.value("qua", std::string());
    m->extra = j.value("extra", std::string());
    m->sign_bytes = j.value("sign_bytes", 0);
    m->verified = j.value("verified", false);

    auto num = [&](const char *key, uint64_t *out)
    {
        if (!j.contains(key))
            return;
        const auto &v = j[key];
        if (v.is_string())
            *out = strtoull(v.get<std::string>().c_str(), nullptr, 0);
        else if (v.is_number_unsigned())
            *out = v.get<uint64_t>();
        else if (v.is_number_integer())
            *out = (uint64_t)v.get<int64_t>();
    };
    num("offset", &m->offset);
    num("init", &m->init_off);

    if (m->name.empty())
        m->name = std::string("qsignt");
    return true;
}

// 模块加载

#ifndef _WIN32

struct BaseSearch
{
    const char *needle;
    uint64_t base;
};

static int phdr_cb(struct dl_phdr_info *info, size_t, void *data)
{
    BaseSearch *bs = (BaseSearch *)data;
    if (info->dlpi_name && strstr(info->dlpi_name, bs->needle))
    {
        bs->base = info->dlpi_addr;
        return 1;
    }
    return 0;
}

#else

static std::string full_path(const std::string &p)
{
    char buf[MAX_PATH];
    DWORD n = GetFullPathNameA(p.c_str(), MAX_PATH, buf, nullptr);
    return (n && n < MAX_PATH) ? std::string(buf, n) : p;
}

static std::string parent_of(const std::string &p)
{
    size_t k = p.find_last_of("/\\");
    if (k == std::string::npos || k == 0)
        return p;
    return p.substr(0, k);
}

static std::vector<std::string> pe_imports(const std::string &path)
{
    std::vector<std::string> out;
    std::string blob = read_file(path);
    if (blob.size() < 0x40)
        return out;
    const uint8_t *d = (const uint8_t *)blob.data();
    uint32_t pe = *(const uint32_t *)(d + 0x3c);
    if (pe + 0x60 > blob.size())
        return out;
    const uint8_t *coff = d + pe + 4;
    uint16_t nsec = *(const uint16_t *)(coff + 2);
    uint16_t optsz = *(const uint16_t *)(coff + 16);
    const uint8_t *opt = coff + 20;
    size_t dd = (*(const uint16_t *)opt == 0x20b) ? 112 : 96;
    uint32_t imp = *(const uint32_t *)(opt + dd + 8);
    if (!imp)
        return out;
    const uint8_t *sh = opt + optsz;
    auto map = [&](uint32_t rva) -> const char *
    {
        for (uint16_t i = 0; i < nsec; i++)
        {
            const uint8_t *e = sh + (size_t)i * 40;
            uint32_t vs = *(const uint32_t *)(e + 8);
            uint32_t va = *(const uint32_t *)(e + 12);
            uint32_t rs = *(const uint32_t *)(e + 16);
            uint32_t ra = *(const uint32_t *)(e + 20);
            if (rva >= va && rva < va + (rs ? rs : vs))
            {
                size_t off = ra + (rva - va);
                return off < blob.size() ? (const char *)(d + off) : nullptr;
            }
        }
        return nullptr;
    };
    const uint8_t *desc = (const uint8_t *)map(imp);
    if (!desc)
        return out;
    for (int i = 0; i < 512; i++, desc += 20)
    {
        uint32_t name = *(const uint32_t *)(desc + 12);
        if (!name)
            break;
        const char *nm = map(name);
        if (!nm)
            break;
        out.push_back(nm);
    }
    return out;
}

#endif

typedef long long (*SignFn)(const char *, unsigned char *, unsigned, int, unsigned char *);
typedef void (*InitFn)(void *);

class Signer
{
public:
    Manifest m;
    bool send_extra = false;
    uint64_t call_count = 0;

    bool load(std::string *err)
    {
        if (m.offset == 0)
        {
            if (err)
                *err = "manifest 的 offset 为空。请填签名函数 VA";
            return false;
        }
        if (!file_exists(m.wrapper_path()))
        {
            if (err)
                *err = "找不到 " + m.wrapper_path();
            return false;
        }

#ifdef _WIN32
        std::string wp = full_path(m.wrapper_path());
        std::string app_dir = parent_of(wp);
        std::string ver_dir = parent_of(app_dir);
        std::string path_env;
        DWORD plen = GetEnvironmentVariableA("PATH", nullptr, 0);
        if (plen)
        {
            std::vector<char> buf(plen);
            if (GetEnvironmentVariableA("PATH", buf.data(), plen))
                path_env = buf.data();
        }
        SetEnvironmentVariableA("PATH", (app_dir + ";" + ver_dir + ";" + path_env).c_str());
        SetCurrentDirectoryA(ver_dir.c_str());

        for (auto &dep : pe_imports(wp))
        {
            std::string a = dir_join(app_dir, dep);
            std::string b = dir_join(ver_dir, dep);
            LoadLibraryExA(file_exists(a) ? a.c_str() : b.c_str(), nullptr,
                           LOAD_WITH_ALTERED_SEARCH_PATH);
        }

        handle_ = (void *)LoadLibraryA(wp.c_str());
        if (!handle_)
        {
            if (err)
                *err = "LoadLibrary 失败，错误码 " + std::to_string(GetLastError());
            return false;
        }

        base_ = (uint64_t)(uintptr_t)handle_;
#else
        // 部分版本的 wrapper.node 会连带加载这两个库。
        dlopen("libgnutls.so.30", RTLD_LAZY | RTLD_GLOBAL);
        dlopen("libvips-cpp.so.42", RTLD_LAZY | RTLD_GLOBAL);

        handle_ = dlopen(m.wrapper_path().c_str(), RTLD_LAZY);
        if (!handle_)
        {
            if (err)
                *err = std::string("dlopen 失败: ") + dlerror();
            return false;
        }

        BaseSearch bs{"wrapper.node", 0};
        dl_iterate_phdr(phdr_cb, &bs);
        if (bs.base == 0)
        {
            if (err)
                *err = "模块已加载，但基址初始化失败。";
            return false;
        }

        base_ = bs.base;
#endif
        fn_ = (SignFn)(base_ + m.offset);
        if (m.init_off)
            init_fn_ = (InitFn)(base_ + m.init_off);
        return true;
    }

    void sign(const std::string &cmd, int seq, const std::vector<uint8_t> &src,
              std::string *signOut, std::string *extraOut, std::string *tokenOut)
    {
        unsigned char out[BUF_SIZE];
        memset(out, 0, BUF_SIZE);

        std::vector<uint8_t> sbuf(src.empty() ? 1 : src.size(), 0);
        if (!src.empty())
            memcpy(sbuf.data(), src.data(), src.size());

        static const char *kEmpty = "";
        const char *p_cmd = cmd.c_str();
        const char *p_qua = (send_extra && !m.qua.empty()) ? m.qua.c_str() : kEmpty;
        const char *p_uin = "0";
        unsigned char ctx[BUF_SIZE];
        memset(ctx, 0, BUF_SIZE);
        memcpy(ctx + 0x00, &p_cmd, sizeof p_cmd);
        memcpy(ctx + 0x08, &kEmpty, sizeof kEmpty);
        memcpy(ctx + 0x10, &p_qua, sizeof p_qua);
        memcpy(ctx + 0x18, &kEmpty, sizeof kEmpty);
        memcpy(ctx + 0x20, &p_uin, sizeof p_uin);

        std::lock_guard<std::mutex> lk(mu_);
        // init_fn_ 只在第一次调用时执行，后续 sign() 都复用同一个上下文。
        if (init_fn_)
            init_fn_(ctx);
        fn_(cmd.c_str(), sbuf.data(), (unsigned)src.size(), seq, out);
        call_count++;

        size_t tl = std::min<size_t>(out[TOKEN_LEN], 0x100);
        size_t el = std::min<size_t>(out[EXTRA_LEN], 0x100);
        size_t sl = std::min<size_t>(out[SIGN_LEN], 0x100);

        *signOut = hex(out + SIGN_DATA, sl);
        *extraOut = hex(out + EXTRA_DATA, el);
        *tokenOut = hex(out + TOKEN_DATA, tl);

        // 没有 init 的旧版本上，sign 不会自己产出 extra，只能按 protobuf field 2 手工拼。
        if (send_extra && extraOut->empty())
        {
            if (!m.qua.empty())
            {
                std::string raw;
                raw.push_back((char)0x12);
                raw.push_back((char)(unsigned char)m.qua.size());
                raw += m.qua;
                *extraOut = hex((const uint8_t *)raw.data(), raw.size());
            }
            else if (!m.extra.empty())
            {
                *extraOut = upper(m.extra);
            }
        }
    }

private:
    void *handle_ = nullptr;
    SignFn fn_ = nullptr;
    InitFn init_fn_ = nullptr;
    uint64_t base_ = 0;
    std::mutex mu_;

    static std::string hex(const unsigned char *p, size_t n)
    {
        static const char *d = "0123456789ABCDEF";
        std::string s;
        s.reserve(n * 2);
        for (size_t i = 0; i < n; i++)
        {
            s.push_back(d[p[i] >> 4]);
            s.push_back(d[p[i] & 0xf]);
        }
        return s;
    }
    static std::string upper(std::string s)
    {
        for (auto &c : s)
            if (c >= 'a' && c <= 'f')
                c = c - 'a' + 'A';
        return s;
    }
};

// main
int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IONBF, 0);

    std::string version_dir = "versions/example";
    std::string host = "0.0.0.0";
    std::string auth_token;
    int port = 8080;
    bool send_extra = false;

    for (int i = 1; i < argc; i++)
    {
        std::string a = argv[i];
        auto next = [&](const char *d) -> std::string
        { return (i + 1 < argc) ? argv[++i] : d; };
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
        else if (a == "-h" || a == "--help")
        {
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

    Manifest m;
    std::string err;
    if (!load_manifest(version_dir, &m, &err))
    {
        fprintf(stderr, "[!] %s\n", err.c_str());
        return 1;
    }

    Signer sg;
    sg.m = m;
    sg.send_extra = send_extra;
    if (!sg.load(&err))
    {
        fprintf(stderr, "[!] %s 加载失败: %s\n", m.name.c_str(), err.c_str());
        return 1;
    }

    printf("[+] %s %s offset=0x%llx%s sign_bytes=%d\n", m.name.c_str(), m.version.c_str(),
           (unsigned long long)m.offset, m.init_off ? " init=on" : "", m.sign_bytes);

    // 自检：先签一次再挂 HTTP，快速失败。
    std::string s, e, t;
    sg.sign("wtlogin.login", 1, {0x00}, &s, &e, &t);
    if (s.size() < 32)
    {
        fprintf(stderr, "[!] 自检失败，签名长度为 0\n");
        return 1;
    }
    printf("[+] 自检 sign=%zu字节 extra=%zu字节 token=%zu字节\n",
           s.size() / 2, e.size() / 2, t.size() / 2);

    httplib::Server srv;

    auto auth_ok = [&](const httplib::Request &req, httplib::Response &res) -> bool
    {
        if (auth_token.empty())
            return true;
        if (req.get_header_value("Authorization") == "Bearer " + auth_token)
            return true;
        res.status = 401;
        res.set_content(json{{"error", "unauthorized"}}.dump(), "application/json");
        return false;
    };

    srv.Get("/health", [&](const httplib::Request &, httplib::Response &res)
            { res.set_content(json{{"status", "ok"}, {"version", m.version}, {"calls", sg.call_count}}.dump(),
                              "application/json"); });

    // 盐巴接口
    srv.Post("/api/sign/sec-sign", [&](const httplib::Request &req, httplib::Response &res)
             {
        if (!auth_ok(req, res)) return;
        json j;
        try {
            j = json::parse(req.body);
        } catch (const std::exception& ex) {
            res.status = 400;
            res.set_content(json{{"code", -1}, {"message", std::string("JSON 解析失败: ") + ex.what()},
                                 {"value", json::object()}}.dump(), "application/json");
            return;
        }
        int seq = 0;
        if (j.contains("seq")) {
            if (j["seq"].is_number_integer()) seq = j["seq"].get<int>();
            else if (j["seq"].is_string()) seq = atoi(j["seq"].get<std::string>().c_str());
        }
        std::string cmd = j.value("command", std::string());
        std::string body = j.value("body", std::string());
        if (cmd.empty()) {
            res.status = 400;
            res.set_content(json{{"code", -1}, {"message", "缺少 command"},
                                 {"value", json::object()}}.dump(), "application/json");
            return;
        }
        std::string s, e, t;
        sg.sign(cmd, seq, from_hex(body), &s, &e, &t);
        json out = {
            {"code", 0}, {"message", ""},
            {"value", json{{"sec_sign", s}, {"sec_token", t}, {"sec_extra", e}}},
        };
        std::string qua = j.value("qua", std::string());
        if (!qua.empty() && !m.qua.empty() && qua != m.qua) out["warning"] = "qua 与当前版本不一致";
        res.set_content(out.dump(), "application/json"); });

    printf("[+] %s 监听 %s:%d\n", m.name.c_str(), host.c_str(), port);
    bool ok = srv.listen(host, port);
    if (!ok)
        fprintf(stderr, "[!] 端口 %d 监听失败\n", port);
    return ok ? 0 : 1;
}
