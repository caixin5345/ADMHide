====================================================================
 ADM Hide - 云端"开发者签名"构建指南 (v5)
====================================================================

【新方案说明】
之前的包是 unsigned/ad-hoc, 超级签服务不认。
v5 改为: GitHub Actions 云端用【你自己的免费 Apple ID】做真正的
开发者签名(带 profile + App Group), 产出和 WQ Files 同格式的 IPA:
  - 超级签服务可以正常重签 (和 WQ Files 一样)
  - 也可以直接安装 (免费签名, 7 天有效)

【准备: 注册一个构建专用 Apple ID】
1. 打开 https://appleid.apple.com 注册一个免费 Apple ID
   (建议专门注册一个, 别用主力账号)
2. 注册时如果强制开启双重验证, 就登录后到
   appleid.apple.com -> 登录与安全性 -> App 专用密码 -> 生成一个
   格式如 xxxx-xxxx-xxxx-xxxx 的密码, 后面 Secrets 填这个专用密码
   (没开双重验证就直接用账号密码)

【准备: 拿到目标设备 UDID】
把要操作的 iPhone 插电脑, cmd 运行:
  MDM\idevice_id.exe -l
记下 40 位 UDID (如 00008101-xxxx...)

【GitHub Secrets 设置】
仓库页面 -> Settings -> Secrets and variables -> Actions -> New secret, 添加 3 个:

  APPLE_ID_USERNAME  = 你注册的 Apple ID 邮箱
  APPLE_ID_PASSWORD  = 密码 (开了双重验证就填 App 专用密码)
  DEVICE_UDID        = 目标设备的 40 位 UDID

【构建】
1. 把本 zip 解压, 覆盖上传到仓库 (v5 的 .github/workflows/build.yml)
2. Actions -> build-ipa -> 重新运行
3. 等 10-15 分钟 (fastlane 申请证书需要时间)
4. Artifacts 下载 ADMHide-ipa

【安装】
方式 A: 直接把 IPA 发给你的超级签服务签 (现在是开发者格式, 它们能正确处理)
方式 B: 用爱思/ideviceinstaller 直接安装 (已为你的 UDID 签名, 7 天有效):
        ideviceinstaller -u <UDID> -i ADMHide.ipa

【使用】
打开 app -> 先点橙色"检查沙盒"确认三行 OK -> 点红色按钮一键删除
-> 手机 respring -> 电脑验证:
   ideviceinfo -u <UDID> -q com.apple.fmip -k IsAssociated  = false
-> 接 ADM-Free 备份恢复

【如果构建报错】
把 Actions 日志的报错部分发我。
常见: 双重验证没关但用了普通密码 -> 改用 App 专用密码
====================================================================
