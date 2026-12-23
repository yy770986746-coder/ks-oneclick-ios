# KSOneClick iOS

iOS port of the Android KS one-click login app. The first milestone is the
pure-protocol CMCC (China Mobile) token layer, the WKWebView gate shell, and
an unsigned GitHub Actions build.

## Current status

- `CMCCPureClient.swift`: pure-protocol CMCC token flow, no `CmccBridge`/CMCC SDK.
  - Normal request: RSA-OAEP-SHA256 (1024-bit public key) + AES/CBC/PKCS5 wrapper,
    `https://rcs.cmpassport.com/unisdk/rs/scripAndTokenForHttps`.
  - Cache branch: plain h JSON + `defendEOF: 0` + persisted `scrip`; rotates the
    scrip on each successful response.
  - AID/scrip/securityphone persisted in Keychain.
  - Constants match the validated Android test: APP_ID `300011862436`,
    APP_KEY `28730CF1DD85D2288ECDBD1C24539773`,
    appsign `0F938C4F0995A83C9BF31F0C64322589`,
    apppackage `com.smile.gifmaker`.
- `CTPureClient.swift`: China Telecom v3.0 presdk.do (RSA PKCS1 + AES-CBC +
  HMAC-SHA1), with the v1.1 preauth.do fallback.
- `CUPureClient.swift`: China Unicom qc -> enrichgw -> AUTH flow (RSA PKCS1 +
  AES-CBC + SHA-256 sign), with the qc Location redirect parsing.
- `Carrier.swift`: SIM carrier detection (CMCC/Unicom/Telecom) with an
  optional `KSCarrier` Info.plist override (`auto`/`CM`/`CU`/`CT`).
- `GateViewController.swift`: WKWebView loads
  `https://kuaiqu.cc/g/<promo>?vid=<vid>&platform=ios`; injects an
  `AndroidBridge` shim that forwards calls to the native `iosBridge`.
- `KuaishouLogin.swift`: placeholder for the existing Python refs or a Swift
  port.
- `project.yml`: XcodeGen project definition. Bundle ID `com.ks.oneclick.ios`,
  display name from `KS_APP_NAME`, promo from `KS_PROMO`.

## GitHub Actions

Workflow: `.github/workflows/ios-unsigned.yml`.

- macOS runner, XcodeGen, simulator compile check.
- Unsigned device archive with `CODE_SIGNING_ALLOWED=NO`.
- Packages `KSOneClick-unsigned.ipa` and uploads the IPA and `.xcarchive`.
- No Apple account is needed for this unsigned build.

## Next steps

1. Wire the Kuaishou login: embed the existing Python refs or port the pure
   Kuaishou protocol to Swift, then report the result to `kuaiqu.cc`.
2. Test `CMCCPureClient` on an iPhone with a China Mobile SIM (WiFi off,
   cellular data on). The pure protocol requires the CMCC gateway auth.
3. Sign the unsigned IPA with the enterprise certificate (or a paid developer
   account) and install on the test iPhone.
4. Per-promoter builds: override `KS_PROMO`, `KS_APP_NAME`, and the app icon in
   the XcodeGen/build script after the base build is stable.
