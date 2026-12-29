# SXBridge-WD — WebDAV 版 PS3 ISO 桥（PS5SX3）

按 SXBridge Helper 的架构重做，把 SMB 换成 **WebDAV**，目标平台先做 **PS5SX3**（PPSA99303）。

## 架构（与 SXBridge 对应）

```
浏览器/手机 UI ──HTTP :8791──▶ Helper (PS5 ELF, root)
                                  │  WebDAV 客户端 (sceHttp2 + sceSsl)
                                  ▼
                              WebDAV 服务器 (http/https, Basic auth)
                                  │  PROPFIND 列表 / GET Range 读
                                  ▼
PS5SX3 进程 ── open/pread ──▶ 占位文件 (/data/homebrew/PPSA99303/rpcs3/games/sxbridge-wd-*.iso)
      ▲                          │ (稀疏文件, 大小为 ISO 大小)
      │ hook                     ▼
  Adapter (fake libSceUserService.sprx) ── socket ──▶ Helper 取数据
```

### 关键机制（已从 SXBridge ELF / PS5SX3 源码确认）

1. **注入点 = ShadowMountPlus 的 fakelib2**
   - ShadowMountPlus 1.7beta5+：如果 `/mnt/sandbox/<TID>_xxx/app0/fakelib2` 存在，会把它挂到沙箱的 `common/lib`
   - 把我们的 fake `libSceUserService.sprx` 放到 `/data/homebrew/PPSA99303/fakelib2/libSceUserService.sprx`
   - PS5SX3 的 eboot 引用了 `libSceUserService`（`sceUserServiceInitialize` / `sceUserServiceGetInitialUser`），启动时会加载它 → 我们的 `module_start` 在 PS5SX3 进程里执行
2. **PS5SX3 读 ISO 的调用**：`::open` / `::pread` / `::fstat`（见 `rpcs3/ps5/filesystem/ps5_fd_pool.h`、`ps5_pooled_file.h`）→ hook `open/pread/read/close/lseek`
3. **占位文件**：`/data/homebrew/PPSA99303/rpcs3/games/sxbridge-wd-<id>.iso`，稀疏文件（ftruncate 到 ISO 大小），PS5SX3 扫描到它并当作游戏
4. **配置**：`/data/sxbridge-wd/adapter.conf`（映射表：id → 占位文件路径 → 远端路径 + 大小）
5. **WebDAV 客户端**：PS5 系统库 `sceHttp2` + `sceSsl`（ps5-payload-sdk 有 stub 与 `samples/http2_get` 示例）：
   - `PROPFIND Depth: 1` + 解析 207 Multi-Status XML（href / getcontentlength）
   - `GET` + `Range: bytes=a-b` 读数据（206）
   - `Authorization: Basic ...`
   - 同时支持 http 与 https
6. **Helper ↔ Adapter 数据通道**：TCP 127.0.0.1:8792 简单二进制协议（magic "SXW1" + id + off + len → status + len + data）；Helper 负责去 WebDAV 取数据（可加内存块缓存）

## 目录

```
sxbridge-wd/
├── helper/       # PS5 ELF 载荷（C + ps5-payload-sdk）
│   ├── main.c    # HTTP 服务 + UI + API + WebDAV 客户端 + 占位文件 + adapter.conf + raw 通道
│   └── ui.h      # 内嵌中文 Web UI
├── adapter/      # fake libSceUserService.sprx（PRX）
│   └── adapter.c # 导出 sceUserService NID + module_start hook open/pread/read/close/lseek
└── .github/workflows/build.yml
```

## 里程碑

- **M1 Helper**：HTTP UI/API、WebDAV 扫描（PROPFIND）、映射（占位文件 + adapter.conf）、raw 读取端点
- **M2 Adapter**：fake libSceUserService.sprx（PRX），hook 文件 IO，socket 取数
- **M3 联调**：上机（14.23 Pro）→ 配 WebDAV → 扫描 → 映射 → 重启 PS5SX3 → 启动游戏

## 风险 / 待解决

- PS5 PRX 构建：ps5-payload-sdk 只出 ELF，不出 PRX；候选：PS4 OpenOrbis 工具链（PS5 能加载 PS4 风格 PRX）或按 SCE 动态表手工构造
- Hook 的权限：adapter 在 PS5SX3 沙箱内要改 libkernel 代码页（mprotect），依赖 kstuff
- HTTPS 证书校验：sceSsl 的 CA 配置待确认（自签证书要跳过校验）
- 性能：每次 pread 一次 HTTP Range 可能慢，后续加块缓存（如 256 KiB 块）
