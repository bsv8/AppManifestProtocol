# AppManifestProtocol

应用单协议：发布者用 App 私钥签名的 Files 发布描述，含展示资料、内嵌图标、
入口 Seed Hash 与全部启动资源的原始 MasterSeed、MIME 和最终大小。

- Go SDK: `go/`（模块 `github.com/bsv8/AppManifestProtocol/go`，包 `appmanifest`）
- TypeScript SDK: `typescript/`（包 `app-manifest-protocol`）

线格式 v1 已冻结：确定性 CBOR map（`bsv8.app-manifest`），签名域
`bsv8.app-manifest.v1`，签名为对 `SHA256(domain ‖ NUL ‖ 未签名 CBOR)` 的
紧凑低 S secp256k1 签名（64 字节）。应用单自身 Seed Hash 为最终 signed CBOR
字节的 MasterSeed Seed Hash。字段、排序、限制与验证规则见工程仓
`docs/AppManifestProtocol/README.md`。固定向量见工程仓 `parity/AppManifestProtocol/`。
