====================================================================
 ADM Hide - 一键隐藏 IPA 云端构建指南
====================================================================

【这是什么】
一个极简 iOS app: 打开后一个红色按钮, 点击后自动:
  1. 用 worse_query 沙盒逃逸拿取 Find My 状态目录的访问权
  2. 备份 fmipstateinfo.plist 到 app 文档目录
  3. 删除该文件 (查找状态"关闭")
  4. 触发 respring 让系统界面重启生效
另有"恢复备份"按钮可还原。

【你需要的】
- 一个 GitHub 账号 (免费, 5 分钟注册: github.com)
- 你的"超级签" (个人 Apple ID 签名, 你已经有了)

【构建步骤】
1. 注册/登录 GitHub
2. 右上角 + -> New repository -> 名字随便(如 admhide) ->
   Public -> Create repository
3. 仓库页面上找 "uploading an existing file" 链接, 把本 zip 里的
   所有文件/文件夹拖进去上传 (保持目录结构:
   ADMHide/ 文件夹, project.yml, .github/ 文件夹)
4. 上传后点 Commit changes -> 页面顶部切到 Actions 标签
   -> 看到 "build-ipa" 工作流自动开始运行
5. 等 5-10 分钟构建完成 (绿色勾)
6. 点进那次运行 -> 底部 Artifacts -> 下载 ADMHide-ipa
7. 解压 zip -> 得到 ADMHide.ipa

【签名安装】(和你装 WQ Files 一样)
用你的超级签/AltStore 流程签 ADMHide.ipa:
- 必须保留 App Group 权限 (group.com.admhide.tool)!
- 装到手机 -> 信任证书 -> 打开 app

【使用】
- 打开 app -> 点红色按钮 -> 手机会 respring(黑屏转圈几秒)
- 电脑验证: ideviceinfo -u <UDID> -q com.apple.fmip -k IsAssociated
  -> false 即成功
- 之后接 ADM-Free 备份恢复, 全套隐藏生效
- 想还原: 打开 app 点"恢复备份"

【原理】
worse_query (github.com/forcequitOS/worse_query, GPL-3.0):
  利用 iOS 26/27 容器管理服务的符号链接跟随漏洞, 以 App Group
  为跳板获取任意容器路径的沙盒令牌。
本 app 集成该开源实现, 删除:
  /private/var/containers/Shared/SystemGroup/
  systemgroup.com.apple.icloud.findmydevice.managed/
  Library/Preference/fmipstateinfo.plist
(实测该文件内容: fmipActive=true <-> 查找开启)

respring 实现源自 Erosion (github.com/jailbreakdotparty/Erosion,
GPL-3.0) 的 WebView 资源耗尽法。

【免责】
仅限你自己拥有/授权设备的研究与测试。操作前备份数据。
====================================================================
