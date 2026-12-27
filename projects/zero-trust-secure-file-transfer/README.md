# ZeroTrustFileShare

基于零信任架构的安全文件传输与共享系统整合版。

## 最简单使用方式

平时演示只需要双击本目录下的：

```text
一键启动系统.bat
```

这个脚本会自动完成：

- 检查 Python
- 安装或检查服务端依赖
- 数据库不存在时自动初始化
- 客户端 exe 不存在时自动打包
- 启动服务端
- 打开客户端 `ZeroTrustClient.exe`
- 自动弹出浏览器页面

浏览器地址：

```text
http://127.0.0.1:8088
```

如果想在 PowerShell 里复制命令运行，请复制这一整行：

```powershell
& ".\一键启动系统.bat"
```

## 目录结构

```text
项目根目录（本 README 所在目录）
  server/      模块A：Flask RESTful 服务端，含 server/crypto/crypto 兼容加密目录
  client/      客户端集成：Flask Web 客户端 + 模块B crypto 加密模块
```

运行时自动生成的内容（首次启动时自动重建，无需手动准备）：
`server/instance/`、`server/uploads/`、`server/downloads/`、`server/.secret_key`、`server/*.pem`、`client/dist/`、`client/.client_state/`。

## 其他脚本

| 脚本 | 用途 |
| --- | --- |
| `一键启动系统.bat` | 推荐入口，演示时双击这个 |
| `05_build_client_exe.bat` | 只重新构建客户端 exe |
| `06_run_client_exe.bat` | 只运行已经构建好的客户端 exe |
| `重置数据库_慎用.bat` | 清空并重建服务端数据库 |

默认账号（首次启动自动创建）：`admin / admin123`、`student01 / student123`、`student02 / student123`、`guest01 / guest123`。