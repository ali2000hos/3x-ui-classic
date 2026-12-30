#pragma once

#include <openssl/evp.h>
#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>
#include <set>
#include <string>

namespace wind {
using namespace rapidjson;
using std::string;

inline Document parse(const string &json) {
    Document d;
    if (json.empty() || json.size() > 4194304 || json.find('\0') != string::npos ||
        d.Parse<kParseValidateEncodingFlag>(json.c_str()).HasParseError() || !d.IsObject())
        throw 1;
    return d;
}

inline const Value &field(const Value &obj, const char *key) {
    if (!obj.IsObject() || !obj.HasMember(key)) throw 1;
    return obj[key];
}

inline string value(const Value &obj, const char *key, bool optional = false) {
    if (optional && !obj.HasMember(key)) return {};
    const auto &v = field(obj, key);
    if (!v.IsString() || (!optional && v.GetStringLength() == 0) || v.GetStringLength() > 16384 ||
        v.GetStringLength() != std::char_traits<char>::length(v.GetString())) throw 1;
    return v.GetString();
}

inline string decode(string in, bool prompt = false) {
    if (in.empty() || in.size() % 4 == 1) throw 1;
    while (in.size() % 4) in += '=';
    string out(in.size(), 0);
    int n = EVP_DecodeBlock(reinterpret_cast<unsigned char *>(out.data()),
                            reinterpret_cast<const unsigned char *>(in.data()), in.size());
    if (in.back() == '=') --n;
    if (in[in.size()-2] == '=') --n;
    if (n <= 0) throw 1;
    out.resize(n);
    for (unsigned char c : out)
        if ((c < 32 || c > 126) && !(prompt && (c == '\n' || c == '\r' || c == '\t'))) throw 1;
    return out;
}

inline string response(const char *step, const char *k1, const string &a, const char *k2, const string &b, const std::set<string> &hosts = {}) {
    StringBuffer buffer;
    Writer<StringBuffer> w(buffer);
    w.StartObject();
    w.Key("step"); w.String(step);
    w.Key(k1); w.String(a.c_str());
    w.Key(k2); w.String(b.c_str());
    if (!hosts.empty()) {
        w.Key("premium"); w.Bool(true);
        w.Key("servers"); w.StartArray();
        for (const auto &host : hosts) w.String(host.c_str());
        w.EndArray();
    }
    w.EndObject();
    return buffer.GetString();
}

template<class API> string run(API &api, const string &input) {
    auto request = parse(input);
    auto auth = value(request, "session", true);
    auto wg = value(request, "wireguard", true);
    auto keep = value(request, "keep", true);
    bool resume = !auth.empty();
    Document session;
    if (resume) {
        auto action = value(request, "action");
        if (request.MemberCount() != 2) throw 1;
        if (action == "logout") {
            api.logout(auth);
            return R"({"step":"logout"})";
        }
        if (action != "sync") throw 1;
        session = parse(api.status(auth));
        if (session.HasMember("errorCode")) {
            if (session["errorCode"] == 701) return R"({"step":"expired"})";
            throw 1;
        }
        wg = "refresh";
    } else {
        if (request.HasMember("action") || (!keep.empty() && (wg.empty() || keep != "yes"))) throw 1;
        auto user = value(request, "username"), pass = value(request, "password");
        auto code = value(request, "code", true), token = value(request, "challenge", true);
        auto answer = value(request, "solution", true);
        if (token.empty() != answer.empty() || user.size() > 256 || pass.size() > 1024 ||
            code.size() > 16 || answer.size() > 128) throw 1;
        if (token.empty()) {
            auto first = parse(api.challenge(user));
            const auto &data = field(first, "data");
            token = value(data, "token");
            if (data.HasMember("captcha")) {
                auto art = decode(value(data["captcha"], "ascii_art"), true);
                return response("need_captcha", "captcha", art, "challenge", token);
            }
        }
        session = parse(api.login(user, pass, code, token, answer));
        if (session.HasMember("errorCode")) {
            if (session["errorCode"] == 1340 && code.empty()) return R"({"step":"need_totp"})";
            throw 1;
        }
        auth = value(field(session, "data"), "session_auth_hash");
    }
    const auto &status = field(session, "data");
    string output;
    try {
        if (field(status, "status") != 1 || (wg.empty() && field(status, "is_premium") != 1)) throw 1;
        auto inventory = parse(api.servers(auth));
        const auto &servers = field(field(inventory, "data"), "servers");
        if (!servers.IsArray() || servers.Empty()) throw 1;
        if (!wg.empty()) {
            auto catalog = parse(api.locations(auth));
            const auto &locations = field(field(catalog, "data"), "locations");
            if (!locations.IsArray() || locations.Empty()) throw 1;
            StringBuffer buf;
            Writer<StringBuffer> w(buf);
            w.StartObject();
            w.Key("step"); w.String("done");
            if (keep == "yes") {
                w.Key("session"); w.String(auth.c_str());
            }
            for (const char *key : {"traffic_used", "traffic_max"}) {
                if (status.HasMember(key) && status[key].IsUint64()) {
                    w.Key(key); w.Uint64(status[key].GetUint64());
                }
            }
            w.Key("premium"); w.Bool(field(status, "is_premium") == 1);
            auto ports = parse(api.portMap(auth));
            const auto &portMap = field(field(ports,"data"),"portmap");
            if (!portMap.IsArray() || portMap.Empty()) throw 1;
            w.Key("portmap"); portMap.Accept(w);
            w.Key("nodes"); servers.Accept(w);
            w.Key("locations"); locations.Accept(w);
            if (wg != "refresh") {
                if (wg.size() != 44) throw 1;
                auto result = parse(api.wireguard(auth, wg));
                w.Key("config"); field(field(result, "data"), "config").Accept(w);
            }
            w.EndObject();
            if (buf.GetSize() >= 4194304) throw 1;
            output = buf.GetString();
        } else {
            std::set<string> hosts;
            for (const auto &node : servers.GetArray()) {
                if (!node.IsObject() || (node.HasMember("fd") && node["fd"] != 0)) continue;
                auto host = value(node, "host");
                if (host.size() > 253 || host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != string::npos) throw 1;
                hosts.insert(host);
            }
            if (hosts.empty()) throw 1;
            auto service = parse(api.credentials(auth));
            const auto &data = field(service, "data");
            output = response("done", "username", decode(value(data, "username")),
                              "password", decode(value(data, "password")), hosts);
        }
    } catch (...) {
        if (!resume) api.logout(auth);
        throw;
    }
    if (!resume && keep.empty()) api.logout(auth);
    return output;
}
}
