#include "login.h"
#include <wsnet/WSNet.h>
#include <chrono>
#include <future>
#include <iostream>
#include <sys/resource.h>
#include <sys/prctl.h>

using namespace wsnet;
using std::string;

struct Client {
    std::shared_ptr<WSNetServerAPI> api;
    template<class Start> string wait(Start start) {
        auto result = std::make_shared<std::promise<string>>();
        auto reply = result->get_future();
        auto pending = start([result](ApiRetCode code, const string &data) {
            result->set_value(code == ApiRetCode::kSuccess ? data : string{});
        });
        if (!pending || reply.wait_for(std::chrono::seconds(7)) != std::future_status::ready) {
            if (pending) pending->cancel();
            throw 1;
        }
        return reply.get();
    }
    string challenge(const string &user) {
        return wait([&](auto cb){return api->authTokenLogin(user, true, cb);});
    }
    string login(const string &user, const string &pass, const string &code, const string &token, const string &answer) {
        return wait([&](auto cb){return api->login(user, pass, code, token, answer, {}, {}, cb);});
    }
    string status(const string &auth) {
        return wait([&](auto cb){return api->session(auth, {}, {}, 0, 0, cb);});
    }
    string servers(const string &auth) {
        return wait([&](auto cb){return api->getServers(auth, 0, cb);});
    }
    string locations(const string &auth) {
        return wait([&](auto cb){return api->getLocations(auth, cb);});
    }
    string portMap(const string &auth) {
        return wait([&](auto cb){return api->portMap(auth, 6, {}, cb);});
    }
    string wireguard(const string &auth, const string &key) {
        return wait([&](auto cb){return api->wgConfigsInit(auth, key, false, cb);});
    }
    string credentials(const string &auth) {
        return wait([&](auto cb){return api->serverCredentials(auth, true, cb);});
    }
    void logout(const string &auth) {
        auto reply = wind::parse(wait([&](auto cb){return api->deleteSession(auth, cb);}));
        if (reply.HasMember("errorCode") && reply["errorCode"] == 701) return;
        if (reply.HasMember("errorCode") || !reply.HasMember("data")) throw 1;
    }
};

int main(int argc, char **argv) {
    rlimit limit{0,0};
    try {
        const bool check = argc == 2 && string(argv[1]) == "--check";
        if ((!check && argc != 1) || setrlimit(RLIMIT_CORE, &limit) != 0 ||
            prctl(PR_SET_DUMPABLE, 0) != 0) throw 1;
        char line[32769];
        if (!check && (!std::cin.getline(line, sizeof(line)) ||
            std::cin.gcount() != static_cast<std::streamsize>(std::char_traits<char>::length(line) + 1))) throw 1;
        if (!WSNet::initialize("linux", "linux", PANEL_VERSION "-3x-ui", "", "", "3", false,
                               "en", "", nullptr, false, "")) throw 1;
        string output;
        {
            auto net = WSNet::instance();
            if (!net) throw 1;
            if (!check) net->setConnectivityState(true);
            Client client{net->serverAPI()};
            if (!client.api) throw 1;
            client.api->setIgnoreSslErrors(false);
            output = check ? R"({"step":"ready"})" : wind::run(client, line);
        }
        WSNet::cleanup();
        std::cout << output << '\n';
        return 0;
    } catch (...) {
        if (WSNet::isValid()) WSNet::cleanup();
        std::cout << R"({"step":"failed"})" << '\n';
        return 1;
    }
}
