#include "login.h"
#include <cassert>
using std::string;

struct Fixture {
    string initial = R"({"data":{"token":"opaque"}})";
    string session = R"({"data":{"session_auth_hash":"temporary","status":1,"is_premium":1}})";
    string nodes = R"({"data":{"servers":[{"host":"ok.test"},{"host":"ok.test"},{"host":"off.test","fd":1}]}})";
    string ovpn = R"({"data":{"username":"dXNlcg==","password":"dmFsdWU="}})";
    int calls = 0, revoked = 0;
    string challenge(const string &name) { assert(name == "alice"); return initial; }
    string login(const string &user, const string &pass, const string &code, const string &token, const string &answer) {
        assert(user == "alice" && pass == "example" && token == "opaque");
        if (!answer.empty()) assert(answer == "8" && code == "123456");
        ++calls;
        return session;
    }
    string status(const string &auth) { assert(auth == "temporary"); return session; }
    string servers(const string &auth) { assert(auth == "temporary"); return nodes; }
    string locations(const string &auth) { assert(auth == "temporary"); return R"({"data":{"locations":[{"id":42}]}})"; }
    int registered = 0;
    string portMap(const string &auth) { assert(auth == "temporary"); return R"({"data":{"portmap":[{"heading":"WireGuard","ports":["443"],"use":"ip3"}]}})"; }
    string wireguard(const string &auth, const string &key) {
        assert(auth == "temporary" && key.size()==44);
        ++registered;
        return R"({"data":{"config":{"PresharedKey":"test"}}})";
    }
    string credentials(const string &auth) { assert(auth == "temporary"); return ovpn; }
    void logout(const string &auth) { assert(auth == "temporary"); ++revoked; }
};

int main() {
    const string input = R"({"username":"alice","password":"example"})";
    Fixture f;
    auto reject = [&](string in) {
        try { wind::run(f, in); } catch (...) { return; }
        assert(false);
    };
    reject("{}");
    reject(R"({"username":"x","password":"x","challenge":"x"})");
    reject(R"({"username":"alice","password":"bad\u0000example"})");
    f.initial = R"({"data":{"token":"opaque","captcha":{"ascii_art":"OA=="}}})";
    assert(wind::run(f, input) == R"({"step":"need_captcha","captcha":"8","challenge":"opaque"})");
    assert(f.calls == 0);
    assert(wind::run(f, R"({"username":"alice","password":"example","challenge":"opaque","solution":"8","code":"123456"})") ==
           R"({"step":"done","username":"user","password":"value","premium":true,"servers":["ok.test"]})");
    assert(f.calls == 1 && f.revoked == 1);
    f = Fixture{};
    f.session = R"({"errorCode":1340})";
    assert(wind::run(f, input) == R"({"step":"need_totp"})");
    f.session = R"({"errorCode":1341})";
    reject(input);
    assert(f.revoked == 0);
    f.session = R"({"data":{"session_auth_hash":"temporary","status":1,"is_premium":0}})";
    reject(input);
    assert(f.revoked == 1);
    f = Fixture{};
    f.ovpn = "{}";
    reject(input);
    assert(f.revoked == 1);
    f.nodes = R"({"data":{"servers":[]}})";
    reject(input);
    assert(f.revoked == 2);
    f = Fixture{};
    auto response = wind::run(f, R"({"username":"alice","password":"example","wireguard":"refresh"})");
    assert(f.revoked == 1 && f.registered == 0 && response.find("temporary")==string::npos);
    response = wind::run(f, R"({"username":"alice","password":"example","wireguard":"12345678901234567890123456789012345678901234"})");
    assert(f.revoked == 2 && f.registered == 1 && response.find("temporary")==string::npos && response.find("PresharedKey")!=string::npos);
    f = Fixture{};
    reject(R"({"username":"alice","password":"example","keep":"yes"})");
    response = wind::run(f, R"({"username":"alice","password":"example","wireguard":"refresh","keep":"yes"})");
    assert(f.revoked == 0 && f.registered == 0 && response.find("temporary")!=string::npos);
    const string sync = R"({"action":"sync","session":"temporary"})";
    f.session = R"({"data":{"status":1,"is_premium":0,"traffic_used":123,"traffic_max":456}})";
    response = wind::run(f, sync);
    assert(response.find("temporary")==string::npos && response.find("traffic_used")!=string::npos && response.find("traffic_max")!=string::npos);
    reject(R"({"action":"sync","session":"temporary","wireguard":"refresh"})");
    f.session = R"({"errorCode":503})";
    reject(sync);
    f.session = R"({"errorCode":701})";
    assert(wind::run(f, sync)==R"({"step":"expired"})");
    assert(f.calls==1 && f.registered==0 && f.revoked==0);
    assert(wind::run(f, R"({"session":"temporary","action":"logout"})")==R"({"step":"logout"})");
    assert(f.revoked==1);
}
