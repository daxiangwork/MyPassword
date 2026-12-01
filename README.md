# MyPassword

macOS 上的本地密码库。第一版只有桌面应用：没有浏览器扩展，不同步，没有账户，也没有厂商可以帮你找回。

忘掉主密码，数据就没有了。密钥文件和库不放在一起；密钥文件丢了，数据同样没有了。这套程序挡不住键盘记录、调试器、同一用户下的恶意程序，也挡不住你在解锁之后自己去看内存。这些边界写在「关于」里。

## 密码学

只通过 libsodium 的公开接口。

- 主密码先做 NFKD，再用 Argon2id。新建库的内存是 256 MiB，运算次数是 libsodium MODERATE 的 3 倍。2026-12-01 在实现用的机器上，MODERATE（运算次数 3）大约 0.3 秒，乘以 3 之后大约 0.7 秒。
- 得到的种子用 HKDF-SHA-256 和 32 字节密钥文件导出 KEK。KEK 只包裹随机的 256 位 VMK。每条记录有自己的随机条目密钥，再由 VMK 包裹。标题、网址、用户名、口令、备注都由条目密钥加密。
- 加密是 XChaCha20-Poly1305，每次用新的 192 位随机 nonce。
- 密钥文件不写进库文件。改主密码只重新包裹 VMK。
- 低于下限，或者内存超过 1 GiB 的参数，会在跑 Argon2id 之前被拒绝。

Ubuntu 24.04 自带的 libsodium 1.0.18 没有 HKDF-SHA-256，所以核心固定使用 1.0.22。校验和写在 `scripts/build-libsodium.sh`。

## 在这台 Linux 上已经跑过的测试

```sh
cargo test --manifest-path core/Cargo.toml -- --test-threads=1
```

11 项测试通过，大约 14 秒。`make test` 是同一条命令。发布构建：

```sh
cargo build --release --manifest-path core/Cargo.toml
```

产物是 `core/target/release/libmypassword_core.a`，里面有 `vault_create`、`vault_unlock` 和 `vault_lock`。

这台机器没有 Swift 编译器，**macOS 界面没有在这里编译**。不要把它当成已经打出的 .app。

## 在 Mac 上打开

需要 macOS 13 或更新，以及 Xcode 15 或更新。

1. 安装 Rust：<https://rustup.rs>
2. `brew install libsodium pkg-config`。Homebrew 的 libsodium 需要 1.0.19 或更新；更旧的版本没有 HKDF-SHA-256。
3. 用 Xcode 打开 `macos/MyPassword.xcodeproj`，选择 MyPassword，按 Run。
4. 第一次构建会先编 Rust 静态库，再编 Swift 界面。部署目标是 macOS 13。

库文件用 `.mpv`，密钥文件用 `.mpk`。创建时把密钥文件存到和库不同的目录。程序不会把主密码或密钥写进日志。
