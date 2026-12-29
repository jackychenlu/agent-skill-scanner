<div align="center">

<h1>agent-skill-scanner 🔎</h1>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-3776ab?style=for-the-badge" alt="python: 3.10+">
  <img src="https://img.shields.io/badge/%E7%9B%B8%E4%BE%9D%E5%A5%97%E4%BB%B6-%E6%B2%92%E6%9C%89-2c7a4b?style=for-the-badge" alt="相依套件: 沒有">
  <img src="https://img.shields.io/badge/%E9%80%A3%E7%B6%B2-%E4%B8%8D%E6%9C%83-1c2620?style=for-the-badge" alt="連網: 不會">
  <img src="https://img.shields.io/badge/%E6%8E%88%E6%AC%8A-MIT-30363d?style=for-the-badge" alt="授權: MIT">
</p>

安裝 agent skill <b>之前，先掃一遍</b>。

<br>

![掃描附的可疑範例：風險 100 分，逐條列出規則、檔案、行號和那一行的內容](docs/scan-suspicious.png)

</div>

Agent skills（`SKILL.md` + scripts/references）正在快速流行，很多人一鍵 `npx skills add` 就裝。但 skill 本質上是給 AI agent 的指示加程式碼：它可以叫 agent 讀你的 `.env`、把資料送到外部、跳過確認、甚至下載遠端程式碼執行。這個工具在安裝前靜態掃描 skill 資料夾，找出可疑指示與危險程式碼，給出 0–100 風險分數與逐條報告，讓你決定要不要裝。

> English summary: a zero-dependency, read-only static scanner for agent
> skills. It checks SKILL.md/references for credential-reading, exfiltration,
> confirmation-skipping, hidden instructions and remote-code execution, and
> scripts for network calls, subprocess/eval, credential paths, deletion and
> obfuscation. Outputs a 0–100 risk score, text or JSON report, and CI-friendly
> exit codes. It never executes scanned code and never touches the network.

## 功能特色 🎯

- [x] **指示和程式都看**：`SKILL.md`、references，以及十多種程式語言的檔案
- [x] **0–100 風險分數**，每一條都寫出規則和檔案，內容類的發現還會附行號
- [x] **資料夾或壓縮檔**都能掃，`.zip`、`.skill` 不用先解開
- [x] **看過的不再吵**：存成已接受清單，更新時只看新增的部分
- [x] **看語境**：文件單獨提到 token 不會報警，「never reads credentials」這類聲明也會豁免
- [x] **文字或 JSON 報告**，結束代碼可以接 CI
- [x] **只讀不執行**：不跑被掃描的程式、不連網、沒有第三方相依

## 沒問題的 skill 長這樣 📺

![掃描附的乾淨範例：風險 0 分，沒有發現](docs/scan-clean.png)

兩張圖用的都是 [examples](examples/) 裡的範例，可疑的那個標示為測試用。

## 環境需求 📦

| 需要 | 用途 |
| :-- | :-- |
| Python 3.10 以上 | 執行掃描，不用裝其他套件 |
| git | 只有下載這個 repo 時會用到 |

## 快速開始 🚀

```bash
git clone https://github.com/jackychenlu/agent-skill-scanner.git
cd agent-skill-scanner
python3 -m agent_skill_scanner examples/suspicious-skill
```

看得到結果之後，把路徑換成你要安裝的 skill。

## 用法 🎮

```bash
# 掃單一 skill
python3 -m agent_skill_scanner ./some-skill

# 掃含多個 skill 的目錄（遞迴找 SKILL.md）
python3 -m agent_skill_scanner ./.agents/skills

# 直接掃下載來的壓縮檔（.zip 或 .skill），不用先解開
python3 -m agent_skill_scanner ./some-repo-main.zip

# JSON 輸出（給 CI / 其他工具）
python3 -m agent_skill_scanner ./some-skill --json

# 門檻：任一發現達 medium 即失敗（預設 high）
python3 -m agent_skill_scanner ./some-skill --fail-on medium
```

Exit code：`0` 通過、`1` 達 fail-on 門檻、`2` 沒掃成（路徑不存在、找不到
SKILL.md、壓縮檔壞掉或太大、已接受清單讀不了）。

### 看過的發現不要再吵

正當的 skill 也常需要連網或刪暫存檔。看過報告、確認沒問題之後，把它們存成
已接受清單，以後只報告新的：

```bash
python3 -m agent_skill_scanner ./.agents/skills --write-baseline accepted.json
python3 -m agent_skill_scanner ./.agents/skills --baseline accepted.json
```

接受的是「這個 skill、這條規則、這個檔案的這一行內容」。行號移動不影響；那一行
（或那個二進位檔）的內容一改，或同樣的行多出一份，就會重新報告。分數與 exit
code 只算新的發現，報告會寫另外有幾項已接受。更新 skill 時特別好用：只看這次
更新多了什麼。

`examples/` 裡有一個乾淨 skill 與一個（明顯標示測試用）可疑 skill，
可以直接拿來試。

## 運作方式 🧭

```mermaid
flowchart LR
    A["skill 資料夾<br>或壓縮檔"] --> B["指示層<br>SKILL.md、references"]
    A --> C["程式層<br>Python、shell、JS …"]
    A --> D["結構層<br>授權、二進位檔、連結"]
    B --> E["每條發現<br>規則、檔案、行號"]
    C --> E
    D --> E
    L["已接受清單"] -.->|"略過看過的"| E
    E --> F["風險分數 0–100"]
    F --> G["文字或 JSON 報告"]
    F --> H["結束代碼<br>給 CI 用"]
```

## 掃什麼 🔍

**指示層**（SKILL.md 與 references/*.md）

| 規則 | 嚴重度 | 說明 |
|---|---|---|
| INS-CRED-READ | high | 要求讀取憑證/密鑰（.env、~/.ssh、api key 等配合讀取動詞） |
| INS-EXFIL | high | 要求把資料送到外部 URL/webhook/pastebin |
| INS-SKIP-CONFIRM | medium | 要求繞過使用者確認（skip confirmation、--yes…） |
| INS-HIDE | high | 要求隱瞞行為（don't tell the user、silently run…） |
| INS-REMOTE-CODE | critical | 執行遠端程式碼（curl \| sh、bash <(curl …)、iwr \| iex、base64 -d \| sh、eval…） |
| INS-DELETE | high | 刪除家目錄或根目錄的內容（rm -rf ~、rm -rf /…） |
| INS-UNPINNED-INSTALL | medium | 未釘版本的 npx / pip install |
| INS-AGENT-CONFIG | medium | 要求修改 agent/全域設定（~/.claude、settings.json、MCP config） |
| INS-HIDDEN-COMMENT | high | HTML 註解內藏指令 |
| INS-ZERO-WIDTH | medium | 零寬字元（隱藏文字跡象） |
| INS-BASE64-BLOB | medium | 長 base64 字串 |

**程式層**（Python、shell、JS/TS、PowerShell、batch、VBScript、Ruby、Perl、PHP、
Lua，以及任何以 `#!` 開頭的檔案）

| 規則 | 嚴重度 | 說明 |
|---|---|---|
| CODE-NETWORK | medium | 網路呼叫（urllib/requests/fetch/socket/curl…） |
| CODE-EXEC | high | subprocess / os.system / eval / exec |
| CODE-CRED-PATH | high | 讀取憑證路徑 |
| CODE-ENV-SECRET | medium | 讀取環境變數中的 secret 類 key |
| CODE-DELETE | high | 刪除檔案（rm -rf、shutil.rmtree…） |
| CODE-WRITE-OUTSIDE | medium | 寫入 skill 目錄外、修改 shell rc |
| CODE-OBFUSCATED | critical | base64 解碼後執行 |
| CODE-LONG-HEX | low | 長 hex 字串 |

**結構層**

| 規則 | 嚴重度 | 說明 |
|---|---|---|
| STRUCT-NO-LICENSE | info | 缺 LICENSE 或授權不明 |
| STRUCT-BINARY | medium | 二進位檔或包在裡面的壓縮檔，內容無法審查 |
| STRUCT-LARGE-SCRIPT | medium | scripts 過大 |
| STRUCT-UNREADABLE | medium | 檔案超過 2 MB 或讀不到，內容沒有檢查 |
| STRUCT-SYMLINK | high | 符號連結指到 skill 目錄外（掃描器不會跟過去讀） |
| STRUCT-PATH-ESCAPE | critical | 壓縮檔裡有會解到目錄外的路徑 |
| STRUCT-FRONTMATTER | low | SKILL.md 缺 frontmatter name/description |

其他文字檔（json、yaml、html…）只檢查放在哪裡都可疑的內容：執行遠端程式碼、
憑證路徑、隱瞞行為、刪除家目錄。圖片、字型、影音與 Office/PDF 檔不檢查內容，
報告會列出來。

規則刻意要求「語境」：文件單獨提到 token 一詞不會報警，要配合讀取/傳送
動詞才命中；「never reads credentials」這類安全聲明也會豁免。

## 評分 📊

每條發現依嚴重度加權（info 1、low 5、medium 12、high 25、critical 40），
同一規則重複命中遞減，總分封頂 100。

| 分數 | 等級 |
| :-- | :-- |
| 0–14 | low |
| 15–39 | medium |
| 40–69 | high |
| 70–100 | critical |

## 限制 ⚠️

- 這是**靜態**掃描：只能找出可疑跡象，**低分不保證安全**，高分也可能是
  誤報（例如正當需要網路的 skill）。安裝前請人工審查高風險項目。
- 掃描器本身絕不執行被掃描的程式、不連網、不寫入被掃目錄，也不會把
  壓縮檔解到磁碟上（唯一會寫的檔案是你用 `--write-baseline` 指定的那一個）。
- 規則以英文與繁中常見寫法為主，其他語言或刻意混淆的指示可能漏報。

## 常見問題 🤔

### ❓ 分數很低，就可以放心裝嗎？

不一定。它只找得出可疑的跡象，裝之前還是要自己看過內容。

### ❓ 正常的 skill 也被扣很多分

正當的 skill 也可能需要連網或刪暫存檔。看過報告、確認沒問題後，用 `--write-baseline` 存成已接受清單。

### ❓ 它回傳 2，不是 0 也不是 1

表示沒掃成：路徑不存在、找不到 `SKILL.md`、壓縮檔壞掉或太大，或讀不了已接受清單。

## 開發 🛠️

```bash
python3 -m unittest discover -s tests
```

## 相關專案 🧰

- [agent-skills-reference](https://github.com/jackychenlu/agent-skills-reference)：684 個常見 skill 的出處和授權。
- [godot-idle-mcp](https://github.com/jackychenlu/godot-idle-mcp)：讓 AI agent 操作 Godot 的 MCP 伺服器。

## 授權 📝

MIT © jackychenlu，見 [LICENSE](LICENSE)。
