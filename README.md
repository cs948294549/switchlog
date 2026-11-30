# switchlog

交换机 syslog 告警服务。收设备日志，解析成统一事件码，聚合去重后产生告警。

从 `central-server/lib_syslog/` 独立出来：那边是 Flask API + 定时任务，
这边是常驻的流式管线，两者的并发模型和重启频率都不一样，日志风暴时
管线会把 API 进程拖慢。

设计文档在 `docs/syslog_alarm_design.md`。

## 它解决什么

现有告警全接在 Zabbix，靠 SNMP 轮询，原理上漏两类事件：

- **轮询间隔内发生又恢复**：60s 轮一次，两次轮询之间 down 了又 up，
  两次读到的都是 up。一条上行链路每天闪断十几次，业务已经在报超时，
  Zabbix 上却一直是绿的
- **没有对应的 SNMP 指标**：MAC 漂移、STP 拓扑变化、环路检测、
  光模块告警、板卡电源错误，设备只在日志里报

## 管线

```
设备 --UDP 514--> receiver --hash(ip)--> worker x N
                                          │
   l1_prepare        剥信封 + 剥 mnemonic
   l2_blacklist      黑名单，命中即丢
   l3_parser         (vendor, mnemonic) -> event_code / object
   l4_enrich         sysname / hardware / 资产号 / 接口描述
   l5_attrs          state / 窗口 / clear_code，再按设备定 severity
                     ↓ 原子告警
   l6_aggregate      指纹 + 滑动窗口，写 alarm_log
   l7_state_machine  窗口段 -> alarm_list 的一行
                     ↓ 告警决策
   l8_suppress       时间窗静默，填 muted
   l9_emit           写 alarm_list + 发通知
```

**层号就是执行顺序**，文件名带前缀，`ls pipeline/` 出来就是管线的样子。
九层都已落地，只有 L9 的 HTTP 推送通道还是占位（通知先写
`logs/notify.log`，一行一条 JSON）。

**两件事靠定时扫描，不能等日志驱动**，因为它们的触发条件就是"没有新日志"
或"时间到了"（`Runner.sweep()`，维护线程 60s 一次）：

- L7 的 `stateless` 段静默超过窗口 → 自动恢复。没有日志来正是恢复的条件。
  `raise` 类不在这里关，它们等显式的恢复事件
- L8 的静默窗口过了但故障还在 → 恢复通知。否则割接期间 down 了一直没好的口，
  窗口结束后不会再有新日志进管线，这条告警就永远静默

**静默为什么排在状态机之后**（L8 在 L7 后面，而不是跟着解析走）：判据里的
object 要等 L6 聚合、告警状态要等 L7 定；而且放在这里它从热路径（每条日志）
变成冷路径（只有待通知的告警）——一次端口 down 是 3 条日志、1 个指纹、
1 次静默判断，量级从日志条数掉到告警条数，所以四个判据全用正则也不心疼。

**一个窗口段 = 一条告警**。L6 算出的 `(fingerprint, first_seen)` 就是告警的
身份，L7 把它映射到 `alarm_list` 的一行：同段内不管来多少条日志、故障还是
恢复，都只有那一行 —— 恢复事件不判断"有没有活跃告警"，它只是在这一行上盖
恢复标签（`state=clear` + `clear_time`），段内又来故障就翻回 `open`。

这样设备把一条恢复日志发两遍（现网有这种设备）、或者一次故障有两个不同的
恢复 mnemonic 都映射到同一个恢复码（华为一次口 up 打 `hwPortUp` +
`linkDown_clear`，都归 `IF_UP`），第二条都落在同一段里，什么都不做。
一段内反复 down/up 也只有一行，`counter` 看得出抖了多少条日志 —— 所以没有
单独的闪断判定（原设计里"窗口内 N 次开告警 → `IF_FLAP`、禁止自动恢复"
那套已经去掉）。

**两张告警表靠 `fingerprint` 关联**：`alarm_log` 一条日志一行（L6 写，
只留 7 天，排查下钻用），`alarm_list` 一个窗口段一行（L9 写，带 count，
看板用）。指纹在 `alarm_list` 里查不到说明这组日志没到告警阈值，这本身是
有用的信息。阈值判断在 L7 不在 L6：`MAC_FLAP` 配 `600/3`，第一条日志进来时
`alarm_list` 里不该有行，段内攒到第 3 条才算告警。

**L9 的 UPDATE 一律按 `alarm_id` 定位**，不按 `fingerprint`：一个指纹下有
多行（每段一行），按指纹只能"取最新一行"，段切换那一瞬间会串写到隔壁去。

**下钻查日志必须带时间范围**。指纹是 `md5(ip|event_code|object)`，不含时间，
同一个口上周那次 down 和今天这次是同一个指纹。`AlarmDB.getAlarmLogsByAlarm(alarm_id)`
封装了这件事，别自己拼 `where fingerprint=?`。

**窗口是间隔上限，不是固定分桶的边界**。`window_sec=300` 的事件，日志持续
10 分钟只要中间没有超过 5 分钟的空档就是一段、一条告警；要分成两段，间隔
得大于窗口。另有 `max_life`（默认 86400，实际用 `max(它, window_sec)`）：
一段最长活这么久，免得一行告警的 `first_seen` 停在三周前。

**窗口是纯时间窗，不跟着故障状态延长**。一个口 `down` 了两小时才 `up`，
那条 `IF_UP` 超过 `window_sec=300` 就落在新段里，自己是一行"生而恢复"的
记录（故障发生在监控视野之外），上一段那一行保持 `open`。要让一次故障的
`down` 和 `up` 并进同一行，把 `IF_DOWN` 的 `window_sec` 调到覆盖得了
故障持续时长。

**窗口和阈值按故障码那一行算**，不按进来这条事件自己的：段是故障码的段
（指纹也是按 `raise_code` 算的），`IF_UP` 判在不在同一段用的是 `IF_DOWN`
的窗口。所以只需要调故障码那一行，`IF_UP` 那一行的 `window_sec` /
`threshold` 填多少都不影响聚合。

L5 加载 `syslog_event` 时只校一件事：`clear_code` 指向的事件码在表里得有行。
没有行的话它落到默认值 `state=stateless`，这条恢复日志压根不会被当成恢复
处理，那一行告警永远 `open`。

**一切按表来**，代码里不内置任何厂商正则或关键字。设备型号、版本差异
全部下沉到规则表，加一条规则就能支持新事件，不用发版。

## 目录

```
main.py            启动入口，带 --selftest / --replay
test.py            贴一条报文看它在每一层被改成什么样
config/            config_example.py 是模板，config.py 不进 git
pipeline/          一层一个文件，文件名前缀就是执行顺序
  l1_prepare.py      剥信封 + 剥 mnemonic
  l2_blacklist.py    黑名单
  l3_parser.py       解析归一
  l4_enrich.py       设备富化
  l5_attrs.py        事件属性 + 定级
  l6_aggregate.py    指纹聚合 + 滑动窗口
  l7_state_machine.py 段状态机（段 -> alarm_list 的一行）
  l8_suppress.py     告警静默
  l9_emit.py         落库 + 通知
  runner.py          串联各层，worker 只调 handle()
db/                数据源，get_db() 工厂按 kind 建 rule/device/alarm 三个单例
utils/             日志、统计、接口名归一
sql/schema.sql     建表 + 种子数据
docker/            构建与启动脚本
docs/              设计文档
logs/              switchlog.log 运行日志，notify.log 告警通知
```

## 跑起来

```bash
cp config/config_example.py config/config.py    # 填 MySQL 口令

# 1. 建表（四张规则表的种子数据已经在 schema.sql 里）
mysql -h <host> -P <port> -u netops -p netops < sql/schema.sql

# 2. 连库自检：规则表、事件表、设备表各读一次
python main.py --selftest --ip 10.16.249.5

# 3. 贴一条报文看它在每一层被改成什么样（连真库，默认不落 alarm_log/
#    alarm_list，改 test.py 顶部 WRITE_DB=True 才会真的写）
python test.py                      # 报文写在 test.py 顶部的 a = {...}

# 4. 起服务
python main.py                      # 监听 UDP 514
python main.py --port 5514          # 非特权端口，设备侧要配 logging port

# 5. 回放历史日志，统计规则命中率
python main.py --replay syslog/xxx.txt --ip 10.16.249.5
```

514 是特权端口，直接跑需要 root；容器里靠 `--cap-add=NET_BIND_SERVICE`
（启动脚本已带）。

## 容器

```bash
./docker/app_build.sh               # 构建
./docker/app_start.sh               # 启动，映射宿主机 514/udp
./docker/app_start.sh v1 5514       # 换非特权端口

./docker/logs.sh                    # 跟踪日志
./docker/logs.sh stats              # 收包与丢弃统计
./docker/logs.sh gap                # 规则缺口 Top 20
./docker/logs.sh selftest           # 容器内连库自检
```

## 规则怎么配

五张表，职责分开：

| 表 | 管什么 | 谁读 |
|---|---|---|
| `syslog_black_list` | 解析前拦掉的噪声 | L2 |
| `syslog_rule` | `(vendor, mnemonic)` → `event_code`，对象抽取正则 | L3 |
| `syslog_event` | 事件属性：状态、窗口、阈值、恢复码。窗口直接决定看板上是一行还是两行 | L5 |
| `syslog_severity_rule` | 事件定级：`event_code` + 设备 → 级别 | L5 |
| `syslog_mute_rule` | 告警静默：设备 + 事件 + 时间窗 | L8 |

**事件属性单独一张表**是有原因的：`IF_DOWN` 在三家厂商下共十几行匹配规则，
属性挂在匹配行上就有十几份副本，改一次窗口要改十几行，漏一行就出现
"华为的端口 down 窗口 300s、Cisco 的同一个事件还是 600s"这种谁都发现不了的错。

**级别又从事件属性里拆出来**，因为它不是事件的固有属性。同一个 `IF_DOWN`，
`csw` 掉口是核心网段断了（P1），`rsw` 掉口是一个机柜的接入（P3），corp 职场的
`rsw` 掉口压根不用看。一个事件码一行存不下"哪个事件 + 哪台设备"两个维度，
所以定级按规则表走，`priority` 小的先判、首条命中即停：

```
IF_DOWN 的候选链   corp rsw -> csw -> rsw -> IF_DOWN 默认 -> *
```

现网 20 个事件码里 14 个是 P3，所以种子数据用"一条全局兜底 + 只给非 P3 的码
写行"，10 行覆盖全部。新增事件码不写行就是 P3 —— 宁可级别偏低也不要误报 P1。
定级必须排在 L4 富化之后，要按 `sysname` 判设备角色。

**三种"不告警"的区别**，配错了很难查：

| | 配在哪 | 什么时候用 | 日志还在吗 |
|---|---|---|---|
| 黑名单 | `syslog_black_list` | 确定永远是噪声，解析它纯属浪费 | 只在 ES 归档里 |
| `action=ignore` | `syslog_severity_rule` | 这类设备的这个事件永久不用看 | 在，走完整条管线 |
| `muted` | `syslog_mute_rule` | 割接窗口期临时不看，窗口过了自动恢复 | 在，照样写 `alarm_list` |

人工屏蔽（`alarm_list.status=4`）和 `muted` 是两个字段：人工屏蔽要等人去改，
`muted` 是时间窗一过自动恢复通知。

**补规则的依据是 `UNKNOWN_MNEMONIC` 的计数**，不是厂商手册。
`./docker/logs.sh gap` 打出的高频未命中就是下一批该补的，
`vendor` 直接抄那一行的值。照抄手册全表的规则既不背测试也没人维护。

两个配规则时容易踩的坑，写在 `sql/schema.sql` 的注释里：

- `object_regex` 跑在整段正文上（含 `%MNEMONIC:` 前缀），不能用 `^` 锚定，
  否则抓到的是 mnemonic 自己
- `body_match` 必须抄现网正文的原字符串。H3C 是 `changed to down.`，
  华为是 `turned into DOWN state.`，按手册写法臆造会整条规则不命中

`mnemonic=''` 的批量规则（`match_type=contains/regex`）两种报文都会跑：
剥不出 mnemonic 的判整段正文；剥得出但 exact 表没接住的，`pattern` 改判
mnemonic 串本身。后者专治 FAC 段带槽位号/严重度的变体
（`ACLQOS-SLOT1-4-ACLQOS_OVER_THRESHOLD` 这类），一条规则接住所有槽位，
不用逐条枚举。exact 规则永远先判，批量规则只兜底。

## 几个刻意的设计

**同一设备的日志固定落到同一个 worker**（按 IP hash 分区）。这不是优化，
是硬要求：L6 的窗口和 L7 的段状态依赖同设备事件的先后顺序，随机分配会让
`IF_UP` 先于 `IF_DOWN` 被处理，那一行的状态就是错的。

**队列满时丢弃而不是阻塞**。阻塞收包线程会让内核 socket buffer 溢出，
那是无声丢包；主动丢弃能计数、能在统计里看到。

**mnemonic 只剥一次**。黑名单和 parser 都要用，L1 剥好往下透传。
实测 162 字节报文剥一次 0.44us，剥好后 dict 查一次 0.036us —— 这也是
黑名单用 dict 而不是逐条 `str.find` 的原因（20 条规则以上就比剥 mnemonic 还贵）。

**时间统一用采集时间，不用报文自带时间**。设备时钟没同步时日志时间是乱的，
用它算滑动窗口会错判顺序，恢复事件可能排在故障事件前面。

**级别用 P1/P2/P3，不用 syslog 的八级**。`%BGP-5-ADJCHANGE` 是 level 5
（notice），但 BGP 邻居掉了对我们是 P1，两者没有对应关系。

**解析不出来的日志不丢**，记成 `UNKNOWN_MNEMONIC`。这样"漏解析"永远是
可观测的，而不是安静地走进兜底分支假装解析过了。

## 数据库

共用 netops 库。`devices` / `ports` 由 central-server 采集侧维护，这边只读；
`syslog_*` 六张表归 switchlog（四张规则表 + `syslog_alarm_state` + `alarm_log`）；
`alarm_list` 两边都用（switchlog 写，看板读）。

`alarm_log` 的写入量是收到的日志量，日志风暴时一分钟几万行，所以只留 7 天，
维护线程按 `ingest_ts` 分批删。再往前的排查靠 ES 归档。

规则表的增删改查仍在 `central-server/api/api_alarm.py`，switchlog 不带 API。

## 接入覆盖率

没配 syslog 的设备永远不会出日志告警，看起来就是正常的。两项检查：

- **配置侧**：每台设备是否配了 `logging host`、`logging source-interface`、
  日志级别够不够（至少 informational）、NTP 是否同步
- **数据侧**：每台设备最近 24 小时有没有收到过日志，超过的列入缺口清单

设备侧必须配 `logging source-interface`，否则源 IP 不稳定，
按 IP 查 devices 表会漂。
