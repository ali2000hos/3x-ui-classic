package coremgr

import "embed"

// The public source tree contains only the build note until a separate
// distribution review. Only the matching Linux target embeds the archive.
//
//go:embed wsnetbundle/linux-arm64.*
var wsnetFiles embed.FS

func init() {
	wsArchive = "wsnetbundle/linux-arm64.tgz"
	dir, err := wsnetFiles.Open(wsArchive)
	if err != nil {
		return
	}
	dir.Close()
	wsBundle = wsnetFiles
	wsHash = "dfa036a8cb5445071522a13f7f2d3e8d31096aafe2d09f6a2c700137aa7c873f"
	wsLoader = "ld-linux-aarch64.so.1"
	wsPins = map[string]string{
		"NOTICE.txt":            "9c0850b30248be5c0b1a4ca1ab7e581e266c480e282ea7af9fd39af1533497b4",
		"core-1":                "bcf78d2b1ed6f3c6ba89615ff8f9e3676b4dc709436c5587529bc0affbe395e4",
		"core-2":                "65ae91bd0988ecb19337c9e2acc6c5211de427740f3948d8cbd0f61c021f37e7",
		"core-3":                "5ab14784ff5954e048df08bd6460fbd7139e5f3228c1b83d247ffb05152dd30d",
		"core-4":                "3b6432038ab4c5b09be803443e3226acee9696d51eff5be967c9b26f316a48f4",
		"ld-linux-aarch64.so.1": "e2fa552fc16cd677a7a2642944da3c00f8e53613d49d39ae6274c2e551d0fade",
		"libc.so.6":             "fc40e38df5df54fccfaa4fc3040dba6e299721a3d3e7b1024da8ae0ccd584170",
		"libcrypto.so.4":        "1382f3f9db8905b4b5f1b11e9bd6a706c80da4860efd6eae952ea02c43dc9180",
		"libgcc_s.so.1":         "9a146967dc38c3820c5dc21c3209812655f66b6551264072b187bd0e787947e0",
		"libm.so.6":             "a8afb2d1f4a0c5e14c0fc82f794ec839eafe29738907aa92895410f57630bbe2",
		"libssl.so.4":           "c5e798a37802c7adc6f355ea6d9dd8903c4513c724fbb263f50872f998e0d6b1",
		"libstdc++.so.6":        "fff1f0050a33ddf29c44634c7639ac16e2573a61e3daab4fcc4c007b432ccf19",
		"libwsnet.so":           "c45c6a4fe49360f211ffd7f410e511baa3ca95e515bf2beb0d7bf3c6446d66e0",
	}
}
