# install-guard

[English](README.md) | 简体中文

**装之前先扫。Skill、MCP 配置、GGUF——别让 Agent 先跑了再说。**

![install-guard — terminal](assets/demo.svg)

```bash
PYTHONPATH=src python -m install_guard path/to/skill-folder
PYTHONPATH=src python -m install_guard mcp.json model.gguf package.zip --json
PYTHONPATH=src python -m install_guard some-skill --lang zh
```

一条命令。零依赖，Python 3.10+。纯静态：不执行、不解压到磁盘、不联网抓取。
Zip 条目只在内存里读。GGUF 不加载权重，只解析头和张量表。

## 查什么

- **Skill 包**（文件夹、`.zip` 或单个 `SKILL.md`）：下载执行、管道进 shell、
  藏指令和自动批准话术（冲着 Agent 来的）、凭据路径、外传 URL、sudo /
  chmod 777、无限制工具权限（`Bash(*)`）、安装钩子、持久化、清历史、
  不可见/bidi unicode、夹带二进制、夹带 `.env`、符号链接、zip 路径穿越。
- **MCP 配置**（`mcp.json`）：shell 包裹启动、远程服务器（数据出机器）、
  `env` 里明文密钥（输出打码、绝不打印）、现拉远程包（`npx -y`、`uvx`）、
  过宽的文件系统暴露。
- **GGUF 模型**：`tokenizer.chat_template` 注入 + 最后一个张量后藏的载荷。
  复用我们 gguf-guard 的解析器和规则。
- **Ollama Modelfile** 和普通文本/模板走同一套文本规则。

## 判定和退出码

| 判定 | 意思 | 退出码 |
|---|---|---|
| `CLEAN` 干净 | 没查出问题 | 0 |
| `SUSPICIOUS` 可疑 | 中/高危发现，看证据行 | 1 |
| `MALICIOUS` 恶意 | 严重发现（下载执行、外传、路径穿越…） | 2 |
| `INCOMPLETE` 没查全 | 没法完全验证（过大、读不了、格式坏） | 3 |

用法错误退出 `64`。多个目标取最差判定，`MALICIOUS` 不会被 `INCOMPLETE`
盖住。`--json` 给 Agent 和 CI，`--lang zh` 中文判定标签。

## 说实话

只是静态扫描。**干净不等于保证安全**——混淆的、运行时现拉的载荷，任何静态
规则都可能漏。反过来也成立：描述攻击手法的安防文档（包括我们自己的
scan-gguf skill）会被标，因为词是一样的。看证据行，它就是干这个的。
我们在自家 6 个 skill 加合成坏样本上实测：14 个测试全过。

出品 PixelDonkeyStudio。实测，不是估算。MIT 许可证。
