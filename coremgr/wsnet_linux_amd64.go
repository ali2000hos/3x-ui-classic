package coremgr

import "embed"

// The public source tree contains only the build note until a separate
// distribution review. Only the matching Linux target embeds the archive.
//
//go:embed wsnetbundle/linux-amd64.*
var wsnetFiles embed.FS

func init() {
	wsArchive = "wsnetbundle/linux-amd64.tgz"
	dir, err := wsnetFiles.Open(wsArchive)
	if err != nil {
		return
	}
	dir.Close()
	wsBundle = wsnetFiles
	wsHash = "83f1f667f80a5f7fbcc5995b8bdb237e238a46b40c2a67e88858beff3a120041"
	wsLoader = "ld-linux-x86-64.so.2"
	wsPins = map[string]string{
		"NOTICE.txt":           "b6a4f08abce2db1eab19aab0352a829a70dbc4fcffddfc3fcd36f144336e4ed5",
		"core-1":               "01bffa36255171fbc3db9e9dc770b876e147abba8facbdb3d9a7dfd3a0c5717c",
		"core-2":               "dab54798db08445dc49779d0f40cd63ec2a58ebf8143e30c2a78191e870661d0",
		"core-3":               "563d326bc58b85e0ec72f8c72a7b511d09cf1fe0e1e85a4402d69875340d960d",
		"core-4":               "8c0a156bc3c3d3f8162a2fbc09b3802ad4ab659346160e900969a03083e1f45d",
		"ld-linux-x86-64.so.2": "b2df024c2ba0a5885e975534a53531a4af5294a1427deb5518ceea2280e8fdd5",
		"libc.so.6":            "c66a84daaeb6dc9e981282f22685037ba36914860f749c45dff6ab4273f4ffde",
		"libcrypto.so.4":       "27a15bdf87254644f724ff27737911b882bddd8999396ffc5a25af1c5b245aeb",
		"libgcc_s.so.1":        "30c61ab012a4241bed033725a09b61f5fdd3bb7df95ee852d0b096520524c7af",
		"libm.so.6":            "6d567d53e895273ca14a1f9dc164fc6c8d39aed2f60aa46a733c2784228915f3",
		"libssl.so.4":          "14055503d06f8ef7a8e4b7ca4822b29b74cdaf785b337f788d8200c6bdeb26c8",
		"libstdc++.so.6":       "972bb2a18b71140dab0240f8a1f68ab3fb1d56bcd4c4f824a91b70888faf5a00",
		"libwsnet.so":          "ee404a74601b992a4217c3cfe17870c518750500a5beac8f34feb162c82de2f0",
	}
}
