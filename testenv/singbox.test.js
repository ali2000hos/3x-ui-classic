const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto').webcrypto;
const load = name => fs.readFileSync(__dirname + '/../web/' + name,'utf8');
const context = vm.createContext({window:{crypto,location:{protocol:'https:'},atob,btoa},crypto,TextEncoder,TextDecoder});
const {Inbound,DBInbound,Protocols}=vm.runInContext(['util/index','model/inbound','model/dbinbound'].map(n=>load('assets/js/'+n+'.js')).join('\n')+'\n;({Inbound,DBInbound,Protocols})',context);
const plain = value => JSON.parse(JSON.stringify(value));
const row = new Inbound();
assert.equal(row.protocol,'vless');
const original = plain(row.toJson());
assert.deepEqual(plain(Inbound.fromJson(original).toJson()),original);
row.protocol = Protocols.SINGBOX;
const s = row.settings;
assert.equal(s.type,'mixed');
assert.equal(row.clients.length,1);
assert.ok(s.apiPort>=1024 && s.apiPort<=65535);
assert.ok(row.clients[0].password.length>=12);
// Shared client form uses these bindings in inbound edit mode as well.
const modal = load("html/modals/inbound_modal.html");
const expiry = modal.match(/get isExpiry\(\) \{[^}]+\}/)[0];
const editor = vm.runInContext(`({`+expiry+`})`, context);
editor.inbound=row;
editor.client=row.clients[0];
editor.client.expiryTime=1;
assert.equal(editor.isExpiry,true);
editor.client.expiryTime=-86400000;
assert.equal(editor.isExpiry,false);
editor.client.expiryTime=0;
const account = plain(row.clients[0].toJson());
for (const type of Inbound.SingSettings.inboundTypes) {
    s.useType(type);
    const wire = plain(row.toJson());
    const db = new DBInbound({protocol:'sing-box',settings:JSON.stringify(wire.settings)});
    assert.equal(db.toInbound().settings.type,type);
    assert.deepEqual(plain(db.toInbound().settings.toJson()),wire.settings);
    const authenticated = !['tun','tproxy','redirect','cloudflared','direct'].includes(type);
    assert.equal(db.isMultiUser(),authenticated);
    assert.deepEqual(wire.settings.clients, authenticated ? [account] : []);
    if (!authenticated) assert.equal(db.hasLink(),false);
}
s.useType('anytls');
assert.equal(s.hasLink,true);
s.setOption(['inbounds',0,'tls','ech'],{enabled:true});
assert.equal(s.hasLink,false);
s.setOption(['inbounds',0,'tls','ech'],null);
s.useType('vless');
s.setOption(['inbounds',0,'transport'],{type:'grpc',service_name:'svc'});
assert.equal(s.hasLink,true);
s.useType('anytls');
const cert=s.fields.find(f=>f.key==='certificate_path');
s.setOption(cert.path,'/example/cert.pem');
for (const [section,types] of Object.entries(Inbound.SingSettings.templates)) {
    for(const type of types) s.append(section,type);
}
s.append('dns','h3');
s.setOption(['route','final'],'urltest-1');
s.setOption(['route','default_domain_resolver'],'h3-1');
const graph=s.graph;
assert.equal(graph.inbounds[0].tls.certificate_path,'/example/cert.pem');
assert.equal(graph.outbounds.find(o=>o.type==='ssh').server_port,22);
assert.ok(graph.services[0].tls.enabled);
assert.equal(graph.route.final,'urltest-1');
assert.ok(graph.dns.servers.some(o=>o.tag==='h3-2'));
assert.equal(graph.route.default_domain_resolver,'h3-1');
assert.equal(graph.endpoints.find(o=>o.type==='openvpn-client').server_port,1194);
graph.route.rules=[{type:'logical',mode:'and',rules:[{port:443},{network:'tcp'}],outbound:'direct'}];
s.write(graph);
assert.deepEqual(plain(Inbound.fromJson(row.toJson()).settings.graph),plain(graph));
for(const invalid of ['{','null','{"inbounds":[{"type":"mixed"}],"dns":false}','{"inbounds":[{"type":"mixed"}],"http_clients":[null]}','{"inbounds":[{"type":"mixed"}],"outbounds":[null]}','{"inbounds":[]}', '{"inbounds":[{"type":"mixed"}],"route":{"id":9007199254740993}}']){
    s.draft=invalid;
    s.append('dns','https');
    assert.equal(s.graph,null);
    assert.equal(s.draft,invalid);
}
const {CoreManagerMixin} = require('../web/assets/js/model/core_manager.js');
const commands=[];
const manager={...CoreManagerMixin.methods,coreData:{Cores:[{Kind:'sing-box'}],Maintenance:{'sing-box':true}},
    coreConfirm:(action,instance)=>commands.push([action,instance.Kind])};
manager.corePause('sing-box');
manager.corePause('all');
assert.deepEqual(commands,[['maintenanceOff','sing-box'],['maintenanceOn','all']]);
assert.equal(manager.coreStatus({Kind:'sing-box',Enabled:true}),'Maintenance');
manager.coreData.Maintenance={};
assert.equal(manager.coreStatus({Kind:'sing-box',Enabled:true,Running:true,Ready:true}),'API listening');

const draft = new Inbound.SingSettings();
for (const [section,types] of Object.entries(Inbound.SingSettings.templates)) {
    for(const type of types) {
        const path=draft.append(section,type);
        const nodes=draft.nodes();
        const node=nodes.find(n=>n.key===path);
        assert.equal(node.type,type,section);
        for(const f of draft.formFields(node,nodes)) assert.ok(f.name);
    }
}
const peer=draft.nodes().find(n=>n.type==='wireguard');
const p=draft.editNode(peer.key,'peers');
assert.ok(draft.nodes().some(n=>n.key===p));
draft.setOption([...peer.path,'peers',1,'allowed_ips'],['192.0.2.0/24']);
assert.equal(draft.graph.endpoints[peer.path[1]].peers[1].allowed_ips[0],'192.0.2.0/24');
assert.equal(draft.editNode(p,'up'),peer.key+'.peers.0');
draft.setOption(['route','final'],'direct');
draft.setOption(['outbounds',1,'headers'],{outbound:'direct'});
draft.setOption(['outbounds',1,'server'],'direct');
draft.setOption(['route','rules',1,'outbound'],'direct');
draft.setOption(['route','rules',1,'rules',0,'rule_set'],['inline-1']);
draft.setOption(['route','rules',1,'rules',1,'rule_set'],'inline-1');
draft.setOption(['route','default_domain_resolver'],{server:'h3-1',timeout:'5s'});
draft.setOption(['dns','rules',0,'server'],'h3-1');
draft.setOption(['route','rule_set',1,'http_client'],'go-1');
draft.setOption(['inbounds',0,'tls'],{enabled:true,certificate_provider:'acme-1'});
draft.setOption(['route','extension'],{untouched:true});
const before=draft.draft;
assert.equal(draft.editNode('outbounds.0','delete'),undefined);
assert.equal(draft.editNode('outbounds.0','rename','inline-1'),undefined);
assert.equal(draft.editNode('outbounds.0','rename',' x'),undefined);
assert.equal(draft.draft,before);
for(const [tag,next] of [['direct','egress'],['inline-1','country'],['h3-1','resolver'],['go-1','http'],['acme-1','provider']]) {
    const node=draft.nodes().find(n=>n.tag===tag);
    assert.ok(draft.dependencies(tag).length>0);
    assert.equal(draft.editNode(node.key,'delete'),undefined);
    assert.equal(draft.editNode(node.key,'rename',next),node.key);
    assert.equal(draft.dependencies(tag).length,0);
}
const g=draft.graph;
assert.equal(g.route.final,'egress');
assert.equal(g.outbounds[1].headers.outbound,'direct');
assert.equal(g.outbounds[1].server,'direct');
assert.equal(g.route.rules[1].outbound,'egress');
assert.equal(g.route.rules[1].rules[0].rule_set[0],'country');
assert.equal(g.route.rules[1].rules[1].rule_set,'country');
assert.equal(g.route.default_domain_resolver.server,'resolver');
assert.equal(g.route.default_domain_resolver.timeout,'5s');
assert.equal(g.dns.rules[0].server,'resolver');
assert.equal(g.route.rule_set[1].http_client,'http');
assert.equal(g.inbounds[0].tls.certificate_provider,'provider');
assert.equal(g.route.extension.untouched,true);
assert.ok(g.outbounds.find(o=>o.type==='selector').outbounds.includes('egress'));
assert.equal(draft.editNode('route.rules.1','logical'),'route.rules.1.rules.2');
assert.equal(draft.editNode('route.rules.1.rules.2','delete'),'inbounds.0');
assert.equal(draft.graph.route.rules[1].rules.length,2);
const resolver=draft.nodes().find(n=>n.type==='hosts');
const hostsKey=[...resolver.path,'predefined'];
assert.equal(draft.setHost(hostsKey,'invalid host',['127.0.0.1']),false);
assert.ok(draft.setHost(hostsKey,'test.example',['192.0.2.1','2001:db8::1']));
assert.ok(draft.setHost(hostsKey,'outbound',['192.0.2.2']));
assert.deepEqual(plain(draft.graph.dns.servers[resolver.path[2]].predefined['test.example']),['192.0.2.1','2001:db8::1']);
assert.ok(draft.setHost(hostsKey,'test.example',[]));
assert.deepEqual(plain(draft.graph.dns.servers[resolver.path[2]].predefined),{outbound:['192.0.2.2']});
const native=new Inbound.SingSettings();
for(const type of ['mixed','socks','naive','hysteria']) {
    native.useType(type);
    assert.ok(native.hasLink);
}
native.useType('naive');
native.setOption(['inbounds',0,'network'],'udp');
assert.equal(native.hasLink,false);
native.useType('hysteria2');
native.setOption(['inbounds',0,'obfs'],{type:'gecko'});
assert.equal(native.hasLink,false);
native.setOption(['inbounds',0,'obfs'],{type:'salamander',password:'example'});
assert.equal(native.hasLink,true);
native.setOption(['inbounds',0,'realm','token'],'example');
native.setOption(['inbounds',0,'realm','token'],null);
assert.equal(native.graph.inbounds[0].realm,undefined);
native.setOption(['__proto__','unsafe'],true);
assert.equal(native.graph.unsafe,undefined);
console.log('OK');
