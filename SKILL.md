---
name: triage-syslog-gap
description: "处理用户贴来的 switchlog 原始日志（PARSE_FAIL / UNKNOWN_MNEMONIC，或已知事件码但 object 提取错误）。判断该拉黑、并入已有 event_code，还是新建 event_code，先给一张处置表让用户确认，再在 sql/schema.sql 落地改动、生成对应 patch_*.sql。适用于用户贴一段原始 syslog 行、说\"处理一下\"/\"加规则\"/\"屏蔽\"/\"合并到 XXX\"之类请求的场景。"
---

# 处理 switchlog 日志缺口

用户贴一段原始 syslog（PARSE_FAIL、UNKNOWN_MNEMONIC，或已有规则但对象
抽错），要求屏蔽、配规则、并入某个事件码，或只是问"这条怎么处理"。

四步：**批量验** → **定处置** → **表格确认** → **落地+校验**。

一批几十条也只验一轮、只校验一轮。不要逐条跑脚本、逐条 grep、逐条读
schema 的上下文 —— 那是上一版这个文档最大的浪费。

## 第一步：一个脚本批量验完

把用户给的**所有**样本塞一个 list 跑一次，同时出两样东西：

```python
import re
src = open("pipeline/l1_prepare.py", encoding="utf-8").read()
ns = {"re": re}
exec(src[src.index("MNEMONIC_REGS = ("):src.index("def prepare(")], ns)

samples = [   # (样本原文, 候选 object_regex)
    ("<187>Nov 27 10:00:00 2026 rsw1 %%01LACP/3/LAG_DOWN_REASON_EVENT:"
     "(TrunkName=Eth-Trunk1, PortName=XGigabitEthernet0/0/1, Reason=PortDown)",
     r"PortName=([^,)\s]+)"),
]
for raw, reg in samples:
    _, body, readable = ns["split_envelope"](raw)
    mn = ns["strip_mnemonic"](body)
    obj = re.search(reg, body) if reg else None
    print(f"{mn or '(空)':40} readable={readable or bool(mn)} "
          f"obj={obj.group(1) if obj else '*** 抽不出 ***'}")
```

- **正则从源文件里截，不要凭记忆手抄**（手抄的 `TS_REGS` 和真实的对不上过）。
- 剥出非空 → 必须 `match_type='exact'` + 完整 mnemonic。剥出空串 → 才配
  `mnemonic=''`。配成 `mnemonic=''` 但实际剥取非空是真实发生过的 bug：
  `_pick()` 在 mnemonic 非空时只查 exact 表，规则直接哑火、从未生效。
- **raise/clear 成对的两侧样本一起跑**，确认抽出的字符串**完全相同**，
  否则 clear 关不掉 raise。并入已有码的，把那条已有规则的样本也放进去
  一起跑 —— 对象抽得不一样就是两个指纹，一次故障两行告警。
- 用户贴的往往是 `display logbuffer` 回显，不是线上格式（回显有前导 `%`、
  没有 `%%NN` 版本号、没有 `-DevIP=`），按线上格式验。

查重一次就够，不用逐条：

```bash
grep -n "mnemonic1\|mnemonic2\|候选event_code" sql/schema.sql
grep -rn "mnemonic1\|mnemonic2" sql/log_config.txt sql/log_ignore.txt
```

那两份 txt 是上一套系统的清单，整份都不导入：`log_ignore.txt` 命中说明
之前已判过是噪声，`log_config.txt` 命中能看到老系统等级。**等级可以参考，
描述不能照抄** —— `VPC-2-L3_VPC_UNEQUAL_WEIGHT` 在 `log_config.txt` 第 558
行写的"思科nxosvpc路由配置不一致"是误读正文。

## 第二步：定处置

1. **设备标准行为/操作留痕** → 拉黑。重启自检、配置操作记录、协议正常
   生命周期（OSPF LSA MaxAge、SSH 登录成功、NTP leap 从 3 变 0）。
2. **已有 event_code 的新写法** → 并入，不新建。换厂商/换固件后的另一个
   mnemonic，或同一次故障的另一个子系统视角（一次电源故障 PLATFORM/PFMA/
   NOHMS 各打一条）。
3. **全新故障/风险信号** → 新建 event_code。
4. **已有规则但对象抽错** → 改 object_regex，不新建规则（event_code /
   object_regex 不在 uniq_match 里，走 UPDATE）。

判断要点：

- **看正文有没有真实检测结果，不看严重度数字。** 正文一个可变字段都没有
  = 抽不出对象 = 没有告警价值。`VPC-2-L3_VPC_UNEQUAL_WEIGHT` 严重度写 2，
  正文却是句固定提醒，设备并没真去比对两边配置。
- **并入的前提是对象抽得出同一个字符串，抽不齐就拉黑。** 华三
  `LAGG/6/LAGG_INACTIVE_PHYSTATE` 写接口缩写名 `XGE1/0/49`，同毫秒的
  `IFNET/3/PHY_UPDOWN` 写全名 `Ten-GigabitEthernet1/0/49`，归 IF_DOWN 会
  让一次抖动出两行告警 —— 拉黑，故障由 IFNET 那两条覆盖。华为
  `LACP/TRUNK` 的 `PortName=` 是全名，和 PHY_UPDOWN 一字不差，所以能并。
- **同一个 mnemonic 可能有两个相反方向。** 整条归一个码会让反向那半变
  误报：`ETHPORT-5-IF_HARDWARE` 现网 14 条 = 7 条拔模块 + 7 条插回去。
  条数是偶数、正文尾部能分两组就是这个信号，靠 body_match 分开。
- **大杂烩 mnemonic 要用 body_match 卡死正文。** `KERN-0-SYSTEM_MSG` 配
  `'soft lockup'`、`DAEMON-3-SYSTEM_MSG` 配 `'NTP Receive dropping message'`
  —— 不卡的话该档下所有内核消息都被吞成一个码，其余内容从缺口清单里消失。
  严重度数字不同就是不同 mnemonic（KERN-0 / KERN-2 / KERN-3 互不影响）。
- **body_match 能不用就不用。** 它只该用来分方向（拔/插）或切开真正的
  大杂烩；整个 mnemonic 都是一类故障就直接整档归一个码。KERN-0-SYSTEM_MSG
  试过配 `'soft lockup'`，漏了连写的 `softlockup`；改成 `'lockup'` 又漏了
  `END: PANIC REPORT GENERATED` —— 每次漏都是一条日志照旧落缺口清单。
  它还是大小写敏感的子串判断，非用不可时拿第一步脚本 `in` 一遍，确认能
  覆盖现网所有变体。
- **有恢复日志才配 raise/clear 对，没有就配 stateless。** raise 类一旦恢复
  日志缺失就是一行永久 open 的假告警 —— `l7` 的 `sweep()` 不碰 raise 类，
  没有任何兜底会去关它。已经是 stateless 的码，不要为了一条恢复日志改成
  raise，把恢复日志并进同码当 counter 用即可。
- **正文会自相矛盾，能登设备就别只读日志。** 只读的 `display`（MCP 的
  `run_cmd`）不是变更，可以直接查。`OPTICAL_WARNING_OCCUR` 说
  "voltage was too high: CurrentValue = 3.39 V, Threshold =3.53 V"，当前值
  比门限还低 —— 这种写法就是该登设备的信号（实测预警门限 3.47V 也没到，
  `display transceiver alarm` 回 None，50 秒后自清），有回显才敢配 ignore。
- **容器型 mnemonic 别整条拉黑。** 同一个 mnemonic 既有误报的电压/温度，
  也有真有价值的收光低，而规则层只能做字符串匹配、比不了数值大小。做法：
  正常解析归档 + 定级表配 `action='ignore'`，真故障留给另一档（那次是
  `OPTMOD/2/OPTICAL_ALARM`）。
- **有资产/回溯价值的配 ignore，不配黑名单。** 非原厂光模块、PoE 插拔、
  缓存水线 —— 不是即时故障，但哪天该口出丢包，第一个该排除的嫌疑就是它，
  拦在 L2 就查不了了。

## 第三步：给表格，等确认

**确认前不要动任何文件。** 一条也别先写。表格一行一条，理由一句话：

| # | 量 | vendor | mnemonic | 处置 | event_code | object_regex / 理由 |
|---|---|---|---|---|---|---|
| 1 | 21 | cisco_nx | ETHPORT-3-IF_UNSUPPORTED_TRANSCEIVER | 新码 | `SFP_UNQUALIFIED` | `interface\s+([^\s,(]+)`；P3+ignore，模块在跑不是即时故障 |
| 2 | 2 | h3c | LAGG/6/LAGG_INACTIVE_PHYSTATE | 拉黑 | — | 写缩写名 XGE1/0/49，与 PHY_UPDOWN 全名不同指纹 |

表格末尾写一行改动量（黑名单 +N / 规则 +N / 事件码 +N / 定级 +N），
用户一眼能看出范围。

- 处置只写四个词之一：**拉黑 / 并入已有 / 新码 / 修正则**。
- 表格里就把分歧点摆出来，不要再单独发问题轰用户 —— 用户改哪条就按改的
  来，没提的照表执行。只有"要推翻 schema 里已记录的*故意保留*决定"才值得
  单独问一句（真实案例：`SHELL/4/SHELL_CMD_MATCHFAIL` 原是"故意不拦的审计
  信号"，后来用户要求拉黑）。

## 第四步：落地 schema.sql + patch，一次校验

`sql/schema.sql` 是整库重建脚本（`DROP`+`CREATE`+种子数据），线上库不能
重跑，所以**改 schema.sql 的同时必须给 `sql/patch_YYYYMMDD_主题.sql`**，
两边内容一一对应。

落 schema.sql：

- 新码进 `syslog_event`（参考同类的 `state`/`object_type`/`window_sec`），
  需要单独定级才加 `syslog_severity_rule`，否则走全局兜底 P3。
- 规则进 `syslog_rule`，**挨着同厂商/同族规则放**，不要堆在文件末尾。
- 黑名单进 `syslog_black_list`，`scope='mnemonic'` 优先；只有 mnemonic 剥
  不出来才用 `scope='message'`（每条日志都线性扫，要保持小）。
- **注释写判断依据，不复述正文。** 两三行说清"为什么归这个码""代价是
  什么"，不要把一条黑名单写成二十行论证。
- 推翻了已有决定，把原注释一起改掉（"故意不拦的13条"要改成"12条"并写明
  为什么撤销；补上了等样例的恢复规则，把"等现网回显"那句改掉）。
- **文件末尾"死码清单"和自查条数要跟着改。** 条数**不要在旧数字上做加减**
  —— 注释写过 193/98，实测是 194/103，按注释推的全是错的。用下面脚本实测。

patch 文件：

```sql
-- 补丁：<一句话>
-- 现网样例 / 判断依据 / 推翻了哪个决定
-- 和 schema.sql 的关系：内容已折进 schema.sql。
--   用 schema.sql 重建的库 -> 不用执行；有数据要保留的库 -> 执行本补丁
USE netops;
-- INSERT IGNORE / UPDATE / DELETE，和 schema.sql 的改动完全对应
-- 执行后自查：条数 SELECT + 关键路径 SELECT（如 PSU_OK 下有几条规则）
-- 规则表各层定时刷新，默认 300 秒一轮，等一轮或重启进程
```

- **patch 的列清单照着 DDL 抄。** 手写成 `state_type`（实际 `state`）、
  第 5 列写 `enabled`（实际 `threshold`）、`sample`（实际 `descr`），线上
  报过 ERROR 1054。
- **patch 是一次性的，用户执行完就删。** `sql/` 下看不到某次改动的 patch
  是正常的，不要当成"写丢了"报给用户。全量状态只看 `schema.sql`。
- 多段 patch 写明执行顺序和"不能只执行一半"的后果；代码+SQL 联动的写明
  部署顺序（真实案例：先执行 SQL 再部署代码，中间两边都查不到规则）。

校验跑一次，同时查 schema 和 patch：

```python
import re, collections
def rows(path):                      # -> {表名: [(列清单, 值元组字符串)]}
    s = "\n".join(l for l in open(path, encoding="utf-8") if not re.match(r"\s*--", l))
    out = collections.defaultdict(list)
    for b in re.split(r"(?=INSERT IGNORE INTO)", s):
        m = re.match(r"INSERT IGNORE INTO\s+(\w+)\s*\(([^)]*)\)\s*VALUES", b, re.S)
        if not m: continue
        cols = [c.strip() for c in m.group(2).split(",")]
        d = q = 0; st = None; buf = b[m.end():]
        for i, ch in enumerate(buf):
            if q:
                if ch == q: q = 0
            elif ch in "'\"": q = ch
            elif ch == "(":
                if d == 0: st = i
                d += 1
            elif ch == ")":
                d -= 1
                if d == 0: out[m.group(1)].append((cols, buf[st+1:i]))
            elif ch == ";" and d == 0: break
    return out

def fields(t):                       # 按顶层逗号切，跳过字符串里的逗号
    d = q = 0; cur = ""; o = []
    for ch in t:
        if q:
            cur += ch
            if ch == q: q = 0
        elif ch in "'\"": q = ch; cur += ch
        elif ch == "(": d += 1; cur += ch
        elif ch == ")": d -= 1; cur += ch
        elif ch == "," and d == 0: o.append(cur.strip()); cur = ""
        else: cur += ch
    return [x.strip().strip("'") for x in o + [cur.strip()]]

S = rows("sql/schema.sql"); P = rows("sql/patch_YYYYMMDD_主题.sql")
for tbl, rs in S.items():            # 1) 字段数 2) 实测行数
    for cols, t in rs:
        if len(fields(t)) != len(cols): print(f"!! {tbl} 字段数不符: {t[:70]}")
    print(f"{tbl:22} {len(rs)} 行")
ev = {fields(t)[0] for _, t in S["syslog_event"]}
for _, t in S["syslog_rule"]:        # 3) 规则指向的码存在
    if fields(t)[5] not in ev: print("!! 悬空 event_code:", fields(t)[5])
k = collections.Counter(tuple(fields(t)[:5]) for _, t in S["syslog_rule"])
print("uniq_match 冲突:", {x: c for x, c in k.items() if c > 1} or "无")
rev = collections.Counter(fields(t)[5] for _, t in S["syslog_event"] if fields(t)[5])
print("一个 clear_code 对多个故障码:", {x: c for x, c in rev.items() if c > 1} or "无")
for tbl, rs in P.items():            # 4) patch 每行在 schema 里找得到
    base = {tuple(fields(t)[:5]) for _, t in S[tbl]}
    if rs[0][0] not in [c for c, _ in S[tbl]]: print(f"!! {tbl} 列名和 schema 不一致")
    for _, t in rs:
        if tuple(fields(t)[:5]) not in base: print(f"!! patch 多出: {tbl} {fields(t)[:2]}")
```

实测出来的行数直接拿去更新 schema.sql 末尾的自查注释和 patch 的预期条数。
`clear_code` 一对多会让加载时打 error；拉黑的 mnemonic 如果还配着规则，
就是新造的死码，要么删规则要么写进"死码清单"。

## 不要做的事

- 不要在本地启动/导入 switchlog 的任何模块验证管线行为（没有数据库连接，
  `pymysql` 通常没装）。纯文本/正则验证用一次性脚本，不要 import 项目代码。
- 不要为了"更稳妥"把第一步的脚本拆成好几次跑，或者把 schema.sql 的相关段
  落一节一节读完 —— `grep -n` 定位到行号，读那一段就够。
- 不要在表格确认前改文件，也不要确认后又扩大范围（排查连带发现的别的问题
  —— 真实案例：两条 fuzzy 规则因 mnemonic 实际非空从未生效过 —— 告诉用户、
  在注释里记一笔，不要混进当次改动，也不要代替用户决定修不修）。
- 不要假设"改了 schema.sql 就等于线上生效"，必须同时给出 patch 文件。
