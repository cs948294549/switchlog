-- ============================================================
-- switchlog 数据表
--
-- 共用 netops 库。devices / ports 由 central-server 采集侧维护，
-- switchlog 只读，不在本文件里建。
--
--     mysql -h <host> -P <port> -u netops -p netops < sql/schema.sql
--
-- ############################################################
-- #  本文件会先 DROP 再 CREATE，执行即清空这 8 张表的全部数据。  #
-- #  测试阶段专用，不要对生产库执行。                            #
-- ############################################################
--
-- 被清掉的不只是规则，还有历史数据：
--   alarm_list         聚合告警，看板和 central-server/api/api_alarm.py 在读
--   alarm_log          原子告警（本来留 7 天）
--   syslog_alarm_state 未恢复告警的状态，清掉等于所有活跃告警丢失，
--                      进程重启后已经 down 的口不会再报（日志不会重发）
-- 以及人工改过的东西：定级调整、黑名单、静默窗口、alarm_list.status
-- 的处理状态，全部回到本文件的种子值。
--
-- 生产库要加表或改字段，用 sql/patch_*.sql 走 ALTER / INSERT IGNORE，
-- 不要执行本文件。
--
-- 为什么改成先删再建：CREATE TABLE IF NOT EXISTS 对已存在的表什么都不做，
-- 改了列定义、加了索引都不生效，还会出现"文件里写着、库里没有"的偏差 ——
-- 之前 alarm_list 的 muted 和 syslog_rule 的 uniq_match 都得靠文件末尾的
-- 升级注释手工补。测试阶段直接重建，库的结构永远等于本文件。
--
-- 建表顺序无依赖：8 张表之间没有外键，DROP 的先后无所谓。
--
-- 种子数据一律不写自增主键（rule_id 那几个），交给 AUTO_INCREMENT。
-- 重建之后表是空的，去重本不需要，但 INSERT IGNORE / WHERE NOT EXISTS
-- 都保留着 —— 单独重跑某一节种子数据时还得靠它们。各表的唯一键：
--
--   syslog_black_list     uniq_scope_ip_pattern (scope, ip, pattern)
--   syslog_rule           uniq_match (vendor, mnemonic, match_type,
--                                     pattern, body_match)
--   syslog_event          主键 event_code
--   syslog_severity_rule  uniq_code_ip_sysname (event_code, ip_reg, sysname_reg)
--   syslog_mute_rule      没有唯一键，用 WHERE NOT EXISTS 去重（见该节注释）
--
-- 原来 syslog_rule 的去重靠显式 rule_id，有两个毛病：补丁之间要人工对号
-- （34 被占了就得翻文件找空号），而且同一条规则换个号就能重复插进去。
-- uniq_match 按"匹配身份"去重之后这两个问题都没了。
-- ============================================================

USE netops;

-- ============================================================
-- L2 黑名单：解析前拦截
--
-- 和 L8 抑制表的区别：这层只有 mnemonic/子串 + ip 两个判据，解析前就执行，
-- 命中即丢。要正则、要 mute、要时间窗的规则配到 syslog_suppress_rule 去。
--
--   scope=mnemonic  pattern 是 mnemonic 全名，进 dict，O(1) 命中
--   scope=message   pattern 是全文子串，线性扫
--
-- 能按 mnemonic 配的一律用 mnemonic：实测 162 字节报文逐条 str.find，
-- 20 条规则就和剥一次 mnemonic 一样贵，500 条是 21 倍；而 mnemonic 由
-- L1 剥好透传进来，dict 查一次只要 0.036us。scope=message 那一串要保持小，
-- 每条日志都会扫它。
--
-- 没有 priority：黑名单只有"丢"一个动作，命中哪条结果都一样。
-- (scope, ip, pattern) 建唯一索引，重复配置在入库时就挡住。
-- ============================================================
DROP TABLE IF EXISTS syslog_black_list;
CREATE TABLE syslog_black_list(
    rule_id BIGINT NOT NULL AUTO_INCREMENT COMMENT '规则ID',
    pattern VARCHAR(300) NOT NULL DEFAULT '' COMMENT 'scope=mnemonic时为mnemonic全名，scope=message时为全文子串',
    scope VARCHAR(10) NOT NULL DEFAULT 'mnemonic' COMMENT 'mnemonic=进dict精确命中 / message=全文子串线性扫',
    ip VARCHAR(64) NOT NULL DEFAULT '' COMMENT '限定设备IP，空=所有设备',
    ignore_case TINYINT NOT NULL DEFAULT 0 COMMENT '1=大小写不敏感，只对scope=message生效',
    enabled TINYINT NOT NULL DEFAULT 1 COMMENT '1=启用 0=停用',
    descr VARCHAR(300) NOT NULL DEFAULT '' COMMENT '为什么拦这条，便于日后判断能不能放开',
    hit_count BIGINT NOT NULL DEFAULT 0 COMMENT '累计命中次数，维护线程定期从内存计数器刷过来，不是热路径实时写',
    last_hit_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近一次命中时间(epoch秒)，空=从未命中',
    update_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近更新时间(epoch秒)',
    PRIMARY KEY(rule_id),
    UNIQUE KEY uniq_scope_ip_pattern (scope, ip, pattern),
    INDEX idx_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Syslog解析前黑名单';

-- ============================================================
-- L3 匹配规则：(vendor, mnemonic) -> event_code
--
-- 按 (vendor, mnemonic) 定位，一级 dict 命中；vendor='*' 表示不限，
-- 取 devices.vendor 原值：cisco_nx / cisco_ios / cisco_xr / h3c / huawei / fortinet。
--
--   mnemonic     header 段剥出来的关键字，不含厂商前缀格式差异：
--                Cisco     FAC-SEV-MNEMONIC（%ETHPORT-5-IF_DOWN）
--                Comware   MOD/SEV/MNEMONIC（IFNET/3/PHY_UPDOWN，日志版本号已剥掉）
--                FortiGate logid（0100032003）
--                留空的只对"剥不出 mnemonic 的报文"生效，走模糊匹配
--   match_type   exact=mnemonic 即全部判据；contains=正文含 pattern；regex=正文匹配 pattern
--   body_match   同一 mnemonic 对应多个事件时的消歧子串（Comware 的 up/down
--                共用一条 mnemonic），走 contains，空=不参与
--   object_regex 对象抽取正则，逐 mnemonic 配 —— 同一事件码下不同 mnemonic
--                的正文格式不同，正则没法共用
--   priority     越小越先匹配。同 mnemonic 多规则时靠它控顺序
--                （FOP_CHANGED 的 'to none' 必须排在兜底行前面）
--
-- event_code 上不能建唯一索引：一个事件码天然对应多行（多厂商、多 mnemonic），
-- 同一 mnemonic 也可能对应多个事件码（靠 body_match 分开）。
--
-- 唯一键建在"匹配身份"上：(vendor, mnemonic, match_type, pattern, body_match)
-- 这五列决定一条报文会不会命中这行，五列都相同就是同一条规则，rule_id 是几
-- 无关。有了它，种子数据和补丁都不用再显式写 rule_id ——
-- 交给 AUTO_INCREMENT，INSERT IGNORE 照样去重，本文件照样可重复执行。
--
-- object_regex / priority / descr 不进唯一键：它们是同一条规则的属性，
-- 改正则不该算成一条新规则（否则改一次正则就多出一行，旧行还在生效，
-- 而且 priority 相同时谁先命中取决于 rule_id，排查起来很难看出来）。
-- 要改这三列用 UPDATE 或 REPLACE，不要 INSERT。
--
-- 索引长度 30+80+10+300+200=620 字符 × 4 字节 = 2480 字节，
-- 在 InnoDB DYNAMIC 行格式的 3072 字节上限内，不用加前缀长度。
-- ============================================================
DROP TABLE IF EXISTS syslog_rule;
CREATE TABLE syslog_rule(
    rule_id BIGINT NOT NULL AUTO_INCREMENT COMMENT '规则ID',
    vendor VARCHAR(30) NOT NULL DEFAULT '*' COMMENT 'devices.vendor原值，*=不限厂商',
    mnemonic VARCHAR(80) NOT NULL DEFAULT '' COMMENT 'header段关键字，空=只对剥不出mnemonic的报文走模糊匹配',
    match_type VARCHAR(10) NOT NULL DEFAULT 'exact' COMMENT 'exact/contains/regex',
    pattern VARCHAR(300) NOT NULL DEFAULT '' COMMENT 'contains关键字 / regex正则',
    body_match VARCHAR(200) NOT NULL DEFAULT '' COMMENT '同mnemonic多事件时的消歧子串，须抄现网正文原字符串',
    event_code VARCHAR(50) NOT NULL DEFAULT '' COMMENT '统一事件码，多行可重复',
    object_regex VARCHAR(300) NOT NULL DEFAULT '' COMMENT '对象抽取正则，第一个捕获组即对象',
    priority INT NOT NULL DEFAULT 100 COMMENT '越小越先匹配',
    enabled TINYINT NOT NULL DEFAULT 1 COMMENT '1=启用 0=停用',
    descr VARCHAR(300) NOT NULL DEFAULT '' COMMENT '建议填现网正文样例，便于核对正则',
    update_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近更新时间(epoch秒)',
    PRIMARY KEY(rule_id),
    UNIQUE KEY uniq_match (vendor, mnemonic, match_type, pattern, body_match),
    INDEX idx_vendor_mnemonic (vendor, mnemonic),
    INDEX idx_event_code (event_code),
    INDEX idx_priority (priority),
    INDEX idx_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Syslog解析匹配规则';

-- ============================================================
-- L5 事件属性
--
-- 描述的是"事件"，不是"匹配规则"。IF_DOWN 在现网有 3 家厂商 × 若干条
-- mnemonic 共十几行匹配规则，属性只在这里存一份 —— 改级别改一行、
-- 全厂商同时生效，不会出现"华为的端口 down 是 P1、Cisco 的同一个事件
-- 还是 P2"这种谁都发现不了的错。
--
--   state       raise=开告警 / clear=关告警 / stateless=窗口计数，静默即恢复
--   object_type interface / peer / mac / slot / none，决定对象怎么归一
--   window_sec  聚合窗口；threshold 窗口内达到该条数才告警
--   clear_code  本事件的恢复事件码，如 IF_DOWN -> IF_UP。
--               L7 据此让恢复事件落到故障事件的指纹上，否则告警关不掉
--
-- severity 不在这张表里，在 syslog_severity_rule —— 同一个事件码在不同
-- 角色的设备上不是一个级别（csw 的 IF_DOWN 比 rsw 的要紧），一个事件码
-- 一行存不下这件事。详见下面那张表的注释。
-- ============================================================
DROP TABLE IF EXISTS syslog_event;
CREATE TABLE syslog_event(
    event_code VARCHAR(50) NOT NULL COMMENT '统一事件码',
    state VARCHAR(10) NOT NULL DEFAULT 'stateless' COMMENT 'raise/clear/stateless',
    object_type VARCHAR(20) NOT NULL DEFAULT 'none' COMMENT 'interface/peer/mac/slot/none',
    window_sec INT NOT NULL DEFAULT 300 COMMENT '聚合窗口(秒)',
    threshold INT NOT NULL DEFAULT 1 COMMENT '窗口内达到该条数才告警',
    clear_code VARCHAR(50) NOT NULL DEFAULT '' COMMENT '恢复事件码，空=无显式恢复',
    descr VARCHAR(200) NOT NULL DEFAULT '' COMMENT '事件描述',
    enabled TINYINT NOT NULL DEFAULT 1 COMMENT '1=启用 0=停用',
    update_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近更新时间(epoch秒)',
    PRIMARY KEY(event_code),
    INDEX idx_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Syslog事件属性';

-- ============================================================
-- L5 事件定级：event_code + 设备 -> severity
--
-- 为什么不把 severity 放在 syslog_event 里：那张表一个事件码一行，
-- 只能表达"全网统一"。但同一个 IF_DOWN，csw 掉口是核心网段断了（P1），
-- rsw 掉口是一个机柜的接入（P3），corp 职场的 rsw 掉口压根不用看。
-- 级别取决于"哪个事件 + 哪台设备"两个维度，一个事件码一行存不下。
--
-- 定级跑在 L4 富化之后：那时 sysname 已经从 devices 表补好，可以按设备名
-- 判角色。只按 ip 判也行，但网段和角色不是一一对应的，sysname 更直接。
--
--   event_code  精确事件码，'*'=所有事件
--   ip_reg      源 IP 正则，空=不限
--   sysname_reg sysname 正则，空=不限（设备命名规范见 docs/network/）
--   severity    1=P1 2=P2 3=P3。不看 syslog 自带 level
--               （%BGP-5-ADJCHANGE 是 level 5，但 BGP 邻居掉了对我们是 P1）
--   action      ''=正常告警 / 'ignore'=不开告警
--   priority    越小越先匹配，首条命中即停
--
-- action='ignore' 的事件照样走完管线并落 ES，只是 L7 不开告警。
-- 要彻底不解析的噪声配 syslog_black_list，要按变更窗口静默的配
-- syslog_suppress_rule 的 mute —— 这里管的是"级别"，不是"抑制"。
--
-- priority 的用法，和 syslog_rule 里 FOP_CHANGED 的 'to none' 一个套路：
-- 判据越窄的排越前。corp rsw 那条必须小于通用 rsw 那条，否则
-- rsw1_corp_ts_m21 会先命中 ^rsw 被降成 P3，而不是被忽略。
--
-- event_code='*' 且两个正则都空的那行是全局兜底，唯一允许匹配全网所有
-- 事件的规则。没有它，未配规则的事件码会落到代码里的 P3 默认值，
-- 表里看不出来，所以加载时查不到这行会打 error。
-- 其余规则至少要有一个判据，不然一个笔误就把全网级别改了。
-- ============================================================
DROP TABLE IF EXISTS syslog_severity_rule;
CREATE TABLE syslog_severity_rule(
    rule_id BIGINT NOT NULL AUTO_INCREMENT COMMENT '规则ID',
    event_code VARCHAR(50) NOT NULL DEFAULT '*' COMMENT '精确事件码，*=所有事件',
    ip_reg VARCHAR(300) NOT NULL DEFAULT '' COMMENT '源IP正则，空=不限',
    sysname_reg VARCHAR(300) NOT NULL DEFAULT '' COMMENT 'sysname正则，空=不限',
    severity TINYINT NOT NULL DEFAULT 3 COMMENT '1=P1 2=P2 3=P3',
    action VARCHAR(10) NOT NULL DEFAULT '' COMMENT '空=正常告警 / ignore=不开告警',
    priority INT NOT NULL DEFAULT 100 COMMENT '越小越先匹配，首条命中即停',
    enabled TINYINT NOT NULL DEFAULT 1 COMMENT '1=启用 0=停用',
    descr VARCHAR(300) NOT NULL DEFAULT '' COMMENT '为什么这个级别，便于日后判断能不能调',
    update_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近更新时间(epoch秒)',
    PRIMARY KEY(rule_id),
    UNIQUE KEY uniq_code_ip_sysname (event_code, ip_reg, sysname_reg),
    INDEX idx_priority (priority),
    INDEX idx_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Syslog事件定级规则';

-- ============================================================
-- L8 告警静默
--
-- 只有 mute 一档，判据 ip_reg / event_code_reg / object_reg + 时间窗。
--
-- 原来设计的 drop 和 depend 两档都取消了：
--   drop   确定是噪声的日志用 syslog_black_list 在 L2 截掉。越早丢
--          越省资源，而且那一层按 mnemonic 走 dict，比解析完再丢便宜
--   depend 拓扑抑制依赖运行时的上游可达状态，不是静态规则能表达的，
--          本轮不做
--
-- 跑在 L7 之后，不在 L5 之后：
--   1. 判据里的 object 要等 L3 抽、L6 聚合，级别和状态要等 L5/L7
--   2. 冷路径。只有 L7 判定"需要告警"的聚合告警才过这一层 ——
--      一次端口 down 是 3 条日志、1 个指纹、1 次 mute 判断，
--      量级从日志条数掉到告警条数。所以四个判据全用正则也不心疼
--   3. 被静默的告警照样进聚合、进状态机、照样写 alarm_list，
--      只是不发通知。割接完要能回看那段时间发生了什么
--
-- 匹配字段为空表示"不限"，多个字段同时填写时取与。
-- start_time 必填（空=立即生效），end_time 空=永久静默。
--
-- 一个窗口段只有一行告警，但段内每次"恢复之后又来故障"（L7 的
-- action=reopen）都会重新过一遍这一层。割接窗口一开这些都被压住，
-- 窗口一过还在抖的话下一次 reopen 就漏出来，不用在规则里额外配什么。
-- ============================================================
DROP TABLE IF EXISTS syslog_mute_rule;
CREATE TABLE syslog_mute_rule(
    rule_id BIGINT NOT NULL AUTO_INCREMENT COMMENT '规则ID',
    ip_reg VARCHAR(300) NOT NULL DEFAULT '' COMMENT '设备IP正则，空=不限',
    event_code_reg VARCHAR(300) NOT NULL DEFAULT '' COMMENT '事件码正则，空=不限',
    object_reg VARCHAR(300) NOT NULL DEFAULT '' COMMENT '告警对象正则，空=不限',
    start_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '窗口开始(epoch秒)，空=立即生效',
    end_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '窗口结束(epoch秒)，空=永久静默',
    enabled TINYINT NOT NULL DEFAULT 1 COMMENT '1=启用 0=停用',
    descr VARCHAR(300) NOT NULL DEFAULT '' COMMENT '为什么静默，建议写上变更工单号',
    hit_count BIGINT NOT NULL DEFAULT 0 COMMENT '累计命中次数（告警被压住的次数，不是日志条数），维护线程定期从内存计数器刷过来',
    last_hit_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近一次命中时间(epoch秒)，空=从未命中',
    update_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近更新时间(epoch秒)',
    PRIMARY KEY(rule_id),
    INDEX idx_enabled (enabled),
    INDEX idx_end_time (end_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Syslog告警静默规则';

-- ============================================================
-- L7 告警状态
--
-- 保存**当前窗口段**的状态，进程重启后接着算。同一指纹只保留一行 ——
-- 存的是这个指纹当前在哪一段、那一段对应 alarm_list 的哪一行，
-- 历史段不在这里（它们在 alarm_list 里各有一行）。
--
-- first_seen 是段起点，也就是段的身份。L7 拿它和新进来的事件比：
-- 一样就是同段（改 alarm_id 指向的那一行），不一样就是新段（插新行）。
--
-- raise_count / ignore_counter / ignore_first_seen / ignore_alarm_id 四列
-- 是闪断判定和 ignore 独立计数留下的，功能已经去掉，列保留（不做 ALTER，
-- 省一次现网变更），L7 恒写 0 / 空串。别在这几列上做判断。
--
-- 另外两列**改了用途**，不是列名的原意，看代码别按名字理解：
--   base_severity  存 row_severity —— alarm_list 那一行写着的级别，
--                  和 severity 比才判得出"定级规则改过、那一行要跟着改"
--   flapping       存 row_muted —— alarm_list 那一行是不是静默的。
--                  L9 拿它和 L8 这次的判定比，从"是"变"不是"时要把
--                  status='4' 翻回 '0'。这一跳只有调用方认得出：同一条
--                  UPDATE 里 muted 刚被改成 0，SQL 的 CASE 读到的是旧值
-- ============================================================
-- 注意：清掉这张表等于丢掉所有段的状态。日志不会重发，所以重建后
-- 已经 down 的口不会再产生告警，要等它下次翻动才会重新被发现；
-- 而正在进行中的段会被当成新段，alarm_list 里多一行
DROP TABLE IF EXISTS syslog_alarm_state;
CREATE TABLE syslog_alarm_state(
    fingerprint VARCHAR(64) NOT NULL COMMENT '告警指纹 md5(ip|event_code|alarm_object)',
    ip VARCHAR(64) NOT NULL DEFAULT '' COMMENT '设备IP',
    event_code VARCHAR(100) NOT NULL DEFAULT '' COMMENT '事件码',
    alarm_object VARCHAR(100) NOT NULL DEFAULT '' COMMENT '告警对象',
    mode VARCHAR(20) NOT NULL DEFAULT 'raise' COMMENT 'raise/clear/stateless/ignore',
    state VARCHAR(10) NOT NULL DEFAULT 'idle' COMMENT 'alarm_list那一行的状态 open=告警中 clear=已恢复 idle=ignore段',
    severity TINYINT NOT NULL DEFAULT 3 COMMENT '当前级别',
    base_severity TINYINT NOT NULL DEFAULT 3 COMMENT 'alarm_list那一行写着的级别，和severity比才判得出"定级规则改过"',
    first_seen VARCHAR(10) NOT NULL DEFAULT '' COMMENT '段起点(epoch秒)。这就是段的身份，L7拿(fingerprint,first_seen)定位alarm_list的行',
    last_seen VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近出现(epoch秒)',
    counter INT NOT NULL DEFAULT 0 COMMENT '段内日志条数',
    raise_count INT NOT NULL DEFAULT 0 COMMENT '已废弃，恒0。闪断判定去掉后没有计数点了',
    clear_count INT NOT NULL DEFAULT 0 COMMENT '本段盖过几次恢复标签',
    flapping TINYINT NOT NULL DEFAULT 0 COMMENT '改了用途：存row_muted(alarm_list那行是不是静默的)。原语义闪断标记已废弃',
    alarm_id BIGINT NOT NULL DEFAULT 0 COMMENT '本段对应的 alarm_list 行，0=本段还没插行（未到阈值或insert失败）',
    ignore_counter INT NOT NULL DEFAULT 0 COMMENT '已废弃，恒0。一个段只有一行，ignore不再需要独立计数',
    ignore_first_seen VARCHAR(10) NOT NULL DEFAULT '' COMMENT '已废弃，恒空',
    ignore_alarm_id BIGINT NOT NULL DEFAULT 0 COMMENT '已废弃，恒0',
    updated_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近写入时间(epoch秒)',
    PRIMARY KEY(fingerprint),
    INDEX idx_state (state),
    INDEX idx_last_seen (last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Syslog告警状态';

-- ============================================================
-- 聚合告警列表（L9 写）
--
-- **一个窗口段一行**，不是一个指纹一行：指纹不含时间，同一个口上周那次
-- down 和今天这次是同一个指纹、两个段、两行。L6 算指纹和段、L7 定这条
-- 事件在段里做什么、L8 判静默，最后由 L9 一次写进来 —— muted 跟着其余
-- 字段一起 insert，不是先写再改。原子记录在 alarm_log，靠 fingerprint
-- 关联（下钻必须带时间范围，见那张表的注释）。
--
-- 同一段内不管来多少条日志、故障还是恢复，都只有这一行：恢复事件盖
-- clear_time 和 state=clear，段内又来故障就翻回 open 并清空 clear_time。
-- 所以 L9 的 UPDATE 一律按 alarm_id 定位，不按 fingerprint —— 按指纹只能
-- "取最新一行"，段切换那一瞬间会串写到隔壁那一行上去。
--
-- counter 由维护线程定期同步（Runner.persist）：段内的后续日志多半不产生
-- 动作，L9 不跑，所以这一列会停在插行那一刻。
--
-- 看板和 central-server/api/api_alarm.py 都读这张表。
--
-- 两个字段名沿用 central-server 的老结构，现有分组页面不用改：
--   keyword      存 event_code
--   group_label  存 fingerprint
--
-- 三组状态字段互相独立，不要混用：
--   state   告警自身还成不成立（open/clear），由 L7 段状态机维护
--   status  处理状态（0待处理/1已确认/2已处理/3忽略/4屏蔽/5系统判定忽略），
--           0~4 只有人点才会变，5 是 L9 写入的，人工操作不会选到这个值
--   muted   有没有被 L8 的静默规则压住，窗口一过自动恢复通知
--
-- status=5 和 status=3（人工忽略）、muted（L8静默）看起来都是"不告警"，
-- 但触发源不一样：3 是人点出来的，5 是 L5 定级规则 action=ignore 判定的
-- （哪类设备的哪个事件码永久不告警），muted 是 L8 时间窗临时压住。
-- 分开存是为了不把"系统自动判定"和"人工操作"混进同一份统计里。
--
-- muted 和 status=4（人工屏蔽）看起来像，但生命周期完全不同，所以分开存：
-- 人工屏蔽要一直屏蔽到有人去改；muted 是割接窗口结束就该自动恢复告警。
-- 塞进同一个字段，窗口结束时就得判断"这个 4 是人设的还是规则设的"。
--
-- 三者可以同时成立：割接期间被静默（muted=1），值班也点了已确认
-- （status=1），而故障还没好（state=open）。
-- ============================================================
-- 注意：看板和 central-server/api/api_alarm.py 都在读这张表，
-- 清掉等于告警历史和人工处理状态（status）全部归零
DROP TABLE IF EXISTS alarm_list;
CREATE TABLE alarm_list(
    alarm_id BIGINT NOT NULL AUTO_INCREMENT COMMENT '告警ID',
    ip VARCHAR(300) NOT NULL DEFAULT '' COMMENT '设备IP',
    hostname VARCHAR(300) NOT NULL DEFAULT '' COMMENT '设备名称',
    alarm_type VARCHAR(40) NOT NULL DEFAULT 'syslog' COMMENT '告警来源：syslog/zabbix/flow',
    group_label VARCHAR(100) NOT NULL DEFAULT '' COMMENT '分组标签，存fingerprint',
    msg VARCHAR(500) NOT NULL DEFAULT '' COMMENT '原始报文',
    group_name VARCHAR(100) NOT NULL DEFAULT '' COMMENT '分组名称',
    alarm_object VARCHAR(100) NOT NULL DEFAULT '' COMMENT '告警对象',
    keyword VARCHAR(100) NOT NULL DEFAULT '' COMMENT '关键字，存event_code',
    fingerprint VARCHAR(64) NOT NULL DEFAULT '' COMMENT '告警指纹 md5(ip|event_code|alarm_object)',
    vendor VARCHAR(30) NOT NULL DEFAULT '' COMMENT '设备厂商，L4富化时按devices.vendor原值写入，排查用',
    hardware VARCHAR(100) NOT NULL DEFAULT '' COMMENT '设备型号，L4富化时按devices.hardware写入，排查用',
    object_name VARCHAR(100) NOT NULL DEFAULT '' COMMENT '对象归一化识别名，目前只有接口会填（ports.if_name全名），其它对象类型留空',
    object_alias VARCHAR(200) NOT NULL DEFAULT '' COMMENT '对象人类可读描述，目前只有接口会填（ports.alias接口描述），其它对象类型留空',
    severity TINYINT NOT NULL DEFAULT 3 COMMENT '1=P1 2=P2 3=P3',
    state VARCHAR(10) NOT NULL DEFAULT 'open' COMMENT 'open=告警中 clear=已恢复 idle=ignore判定不告警，没有活跃状态',
    status VARCHAR(1) NOT NULL DEFAULT '0' COMMENT '处理状态 0待处理1已确认2已处理3忽略4屏蔽5系统判定忽略，5由L9写入非人工操作',
    muted TINYINT NOT NULL DEFAULT 0 COMMENT '1=被L3静默规则压住，不发通知。窗口过了自动恢复',
    mute_rule_id BIGINT NOT NULL DEFAULT 0 COMMENT '命中的syslog_mute_rule行，0=没被静默',
    counter INT NOT NULL DEFAULT 1 COMMENT '窗口内日志条数，不是事故次数',
    first_seen VARCHAR(10) NOT NULL DEFAULT '' COMMENT '本段首次出现(epoch秒)',
    last_seen VARCHAR(10) NOT NULL DEFAULT '' COMMENT '最近一次出现(epoch秒)',
    clear_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '恢复时间(epoch秒)，空=未恢复',
    create_time VARCHAR(10) NOT NULL DEFAULT '' COMMENT '创建时间(epoch秒)',
    PRIMARY KEY(alarm_id),
    INDEX idx_ip (ip),
    INDEX idx_group_label (group_label),
    INDEX idx_fingerprint (fingerprint),
    INDEX idx_muted (muted),
    INDEX idx_state (state),
    INDEX idx_status (status),
    INDEX idx_create_time (create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='聚合告警列表';

-- ============================================================
-- L6 原子告警
--
-- 一条日志一行，带指纹。alarm_list 里一条聚合告警是由这里的 N 行支撑的，
-- 看板点一条告警就能下钻到具体是哪几条日志。
--
-- **下钻必须带时间范围。** 指纹是 md5(ip|event_code|alarm_object)，不含
-- 时间 —— 同一个口上周那次 down 和今天这次是同一个指纹。只按指纹查会把
-- 这个口所有历史故障的日志混在一起。指纹定位"哪个口的哪类故障"，时间
-- 范围定位"哪一次"，两个一起才唯一：
--
--     select l.* from alarm_log l
--     join alarm_list a on a.fingerprint = l.fingerprint
--     where a.alarm_id = ?
--       and l.ingest_ts >= a.first_seen - 2
--       and l.ingest_ts <= coalesce(nullif(a.clear_time,''), a.last_seen) + 2
--     order by l.ingest_ts;
--
-- 上界取 clear_time（已恢复）或 last_seen（还在告警中）。两头各放宽 2 秒：
-- 写 alarm_log 是攒批的，日志的 ingest_ts 和 L7 更新 last_seen 的时刻之间
-- 有几秒差，卡死边界会漏掉最后一两条。放宽不会串到上一次故障去 ——
-- 相邻两次之间有一个大于窗口（至少 300s）的空档。
--
-- 代码里封装成了 AlarmDB.getAlarmLogsByAlarm(alarm_id)，看板直接调它。
--
-- 一条告警可能跨 L6 的多个段：一个口持续 down 一小时，L6 按 max_life 切
-- 两段，但 L7 看到已有活跃告警只累加，仍是一条告警。所以下钻的边界用
-- alarm_list 那一行的时间范围，不是 L6 的段标签 —— 用段标签只能查到其中一段。
--
-- 过了 L2 黑名单的日志条条都写，包括噪声码（IF_ATTR_CHG 这类）和没产生
-- 告警的，所以和 alarm_list 对得上 ——
-- 指纹在 alarm_list 里查不到说明这组日志没到告警阈值，这本身是有用的信息。
--
-- 写入量就是收到的日志量，日志风暴时一分钟几万行，所以：
--   1. 只留 7 天，维护线程按 ingest_ts 批量删。排查基本只看近几小时，
--      再往前的靠 ES 归档
--   2. 字段只放排查必需的。设备型号、资产号这些查 devices 表，
--      不在这里存第二份
--
-- ingest_ts 单独建一个索引给清理用。idx_fingerprint_ts 是复合索引、
-- fingerprint 在前，按 ingest_ts 单独做范围扫用不上它。
-- 存的是定长 10 位的 epoch 字符串，字符串比较和数值比较等价
-- （到 2286 年才会多一位）。
--
-- is_read 给排查流程用：下钻看过的日志标一下，下次只看未读的。
-- 和 alarm_list.status（人工处理到哪一步）不是一回事 —— 那个是针对
-- 一条聚合告警的处理状态，这个是针对单条原始日志的阅读标记。
--
-- 和 ES 归档重复是故意的：ES 那条是旁路，原始报文全量进；这张表只留
-- 近 7 天且带指纹，为的是能和告警关联查询。ES 挂了不影响这张表。
-- ============================================================
-- 注意：清掉之后告警下钻就没有原始日志可看了，ES 里还有（旁路全量）
DROP TABLE IF EXISTS alarm_log;
CREATE TABLE alarm_log(
    log_id BIGINT NOT NULL AUTO_INCREMENT COMMENT '原子告警ID',
    fingerprint VARCHAR(64) NOT NULL DEFAULT '' COMMENT '告警指纹，关联alarm_list',
    ip VARCHAR(64) NOT NULL DEFAULT '' COMMENT '设备IP',
    hostname VARCHAR(300) NOT NULL DEFAULT '' COMMENT '设备名称',
    event_code VARCHAR(50) NOT NULL DEFAULT '' COMMENT '事件码',
    alarm_object VARCHAR(100) NOT NULL DEFAULT '' COMMENT '告警对象',
    severity TINYINT NOT NULL DEFAULT 3 COMMENT '1=P1 2=P2 3=P3，L5定级的结果',
    mnemonic VARCHAR(80) NOT NULL DEFAULT '' COMMENT 'header段关键字，排查规则命中用',
    rule_id BIGINT NOT NULL DEFAULT 0 COMMENT '命中的syslog_rule行',
    severity_rule_id BIGINT NOT NULL DEFAULT 0 COMMENT '命中的syslog_severity_rule行',
    msg VARCHAR(1024) NOT NULL DEFAULT '' COMMENT '原始报文',
    is_read TINYINT NOT NULL DEFAULT 0 COMMENT '1=已读，排查时标记看过的日志',
    ingest_ts VARCHAR(10) NOT NULL DEFAULT '' COMMENT '采集时间(epoch秒)，不是设备自报时间',
    PRIMARY KEY(log_id),
    INDEX idx_fingerprint_ts (fingerprint, ingest_ts),
    -- (ip, ingest_ts) 复合，不是 ip 单列：看板上"按设备看这段时间的全部
    -- 日志"走这个索引（getAlarmLogsByDevice）。单列 idx_ip 没有查询在用 ——
    -- 其余查询都走 fingerprint / log_id / ingest_ts，而复合索引的
    -- 最左前缀已经覆盖了按 ip 单独查的场景
    INDEX idx_ip_ts (ip, ingest_ts),
    INDEX idx_ingest_ts (ingest_ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Syslog原子告警，只留7天';

-- ============================================================
-- 种子数据：兜底事件码
--
-- 这三个码是管线自己产生的，必须存在，否则走代码里的 stateless 默认值，
-- 表里看不到它们、窗口也没法调。
--
-- UNKNOWN_MNEMONIC 同时是规则缺口清单的来源：
--     select vendor, mnemonic, count(*) from <日志归档>
--     where event_code='UNKNOWN_MNEMONIC' group by 1,2 order by 3 desc;
-- 高频未命中的就是下一条该补的规则，补规则时 vendor 直接抄这一行的值。
-- ============================================================
INSERT IGNORE INTO syslog_event
    (event_code, state, object_type, window_sec, threshold, clear_code, descr)
VALUES
('UNKNOWN_MNEMONIC', 'stateless', 'none', 600, 1, '',
 'mnemonic 在规则表里没有对应规则，同时是规则缺口清单'),
('PARSE_FAIL',       'stateless', 'none', 600, 5, '',
 '信封解析失败，单台设备持续发垃圾日志即配置错误，窗口内累计5条才报'),
('UNMANAGED_SRC',    'stateless', 'none', 600, 1, '',
 '源IP在devices表里查不到厂商，用于发现未纳管设备');

-- ============================================================
-- 种子数据：事件属性
--
-- 按现网实际会发的事件填，不要照抄厂商手册全表 —— 抄进去的事件
-- 既不背测试也没人维护。
--
-- 判断标准：同一故障同一时刻产生、用户会当成一件事看待的日志，
-- 归到同一个 event_code；先后有意义、需要单独确认的，拆开。
-- ============================================================
INSERT IGNORE INTO syslog_event
    (event_code, state, object_type, window_sec, threshold, clear_code, descr)
VALUES
-- ============ raise 类的 window_sec 为什么是 21600(6h) ============
-- window_sec 不是"告警多久过期"，是**相邻两条日志的间隔上限**（见
-- l6_aggregate 的 _slide：now - last_seen > window_sec 就开新段）。
-- 对 raise/clear 成对的事件码，它实际决定的是**恢复事件还能不能关掉
-- 故障告警**：
--   端口down开一行告警 -> 口一直down期间没有新日志 -> N分钟后up
--   如果 N > window_sec，这条 IF_UP 落到新段，自己变成一行"生而恢复"
--   的记录，原来那行 IF_DOWN 永久停在 open（l7 的 sweep() 明确不关
--   raise 类，没有任何兜底机制会去关它——代码里没有 orphan clear）
--
-- 原来配 300(5min)，而现网故障超过5分钟是常态，等于大部分端口down
-- 告警都关不掉，看板上堆积永不恢复的假告警。
--
-- 取值是两头夹：
--   下限 > 故障典型持续时长（否则恢复关不上）
--   上限 < 两次独立故障的间隔（否则第二次down会REOPEN第一次那行，
--          把两次事故并成一行，还擦掉第一次的恢复时间）
-- 6小时覆盖换模块/改线/割接这类处理周期，同一对象6小时内出两次
-- 独立故障本来就该当成一次事故看。
--
-- clear 类那几行的 window_sec 填多少都不影响聚合（L6 取的是故障码
-- 那一行的值，见 _window_sec 的注释），为了看着不困惑一起改成同值
-- ================================================================
-- 端口与聚合口
('IF_DOWN',        'raise',     'interface', 21600, 1, 'IF_UP',
 '端口down。物理层/链路协议/成员口同时刻产生的几条日志收敛成一条告警。窗口6h保证晚于5分钟的恢复也能关掉这行'),
('IF_UP',          'clear',     'interface', 21600, 1, '',
 '端口up，按IF_DOWN的指纹回关告警'),
-- LAG_DOWN / LAG_UP 已删除（本次改动），聚合口全断并入 IF_DOWN：
--   原因：LAG_UP 没有任何 L3 规则会产生它（扫描确认 0 条），LAG_DOWN
--   的告警开了就永久关不掉。并入 IF_DOWN 后恢复侧由 vendor='*' 的
--   ETHPORT-5-IF_UP 接住（对象格式都是 port-channelN，同指纹）。
--   代价：聚合口全断不再单独定级，跟 IF_DOWN 的阶梯走
--   （csw=P1 / rsw=P3 / corp职场rsw=ignore / 其他=P2），
--   因为 severity 规则没有 object 维度，没法只给 port-channel 配 P1。
--   详见 syslog_rule 里 ETH_PORT_CHANNEL-5-FOP_CHANGED 那几行的注释。
-- LAG_MEMBER_CHG 也删了（本次改动），FOP_CHANGED 的非 'to none' 并入 IF_UP：
--   现网 7 天的 FOP_CHANGED 只有两种正文，'...to none'(87条) 和
--   '...from none to EthernetX'(86条)，一条成员间切换都没有。后者的语义
--   就是"第一个可用成员起来了"，也就是聚合口从全断恢复，归 IF_UP 之后
--   按 IF_DOWN 的指纹把 'to none' 开的那行关掉（对象都是 port-channelN）。
--   原来归 LAG_MEMBER_CHG 时它是独立的 stateless 码，这 86 条各自在
--   alarm_list 占一行 —— 而且定级表里并没有给它配 ignore（只有 syslog_event
--   的注释这么写），实际落全局兜底的 '*' 按 P3 正常告警报出来。
--   并入之后这批日志从"多出一行 P3"变成"关掉一行 IF_DOWN"。
--   真出现 Ethernet1/38 to Ethernet1/39 这种成员间切换也归 IF_UP：那种
--   情况下聚合口本来就是 up 的，没有 open 的行可关，重复 clear 在 L7
--   被吃掉（ACTION_NONE）。详见 syslog_rule 里 FOP_CHANGED 那两行。
--   线上库是 DELETE 掉这一行（本文件的 INSERT IGNORE 对已存在的行不生效）。
-- 路由邻居
('BGP_DOWN',       'raise',     'peer',      21600, 1, 'BGP_UP',
 'BGP邻居down。BFD会话down本次改动已拆出独立的BFD_DOWN，不再并到这个码'),
('BGP_UP',         'clear',     'peer',      21600, 1, '',
 'BGP邻居up'),
-- BGP MD5 口令下发失败。stateless：没有"下发成功"的恢复日志，配好了不会
-- 再打一条来确认。window 21600 跟 BGP_DOWN/UP 一致，同一邻居反复刷算
-- counter 不重复开行。
-- object_type='peer' 抽 peer IP，与 BGP_DOWN/UP 同一种对象。
-- 不并入 BGP_DOWN：这不是邻居 down，是设备拒绝应用认证配置；真掉了会有
-- ADJCHANGE 另打一条，混在一起会把"配置错"报成"链路断"
('BGP_MD5_SET_FAILED', 'stateless', 'peer',  21600, 1, '',
 'BGP邻居MD5口令下发失败。配置问题，到该peer的会话带不了认证，可能一直起不来'),
-- OSPF 这对码从定下来到 2026-12-20 之前，syslog_rule 里一条规则都没有，
-- 一直空转。本次改动补上 '*' + OSPF-5-ADJCHG 的 to DOWN / to FULL 两条，
-- 它们才开始有日志落上来。其他厂商写法（H3C 的 OSPF/5/OSPF_NBR_CHG、
-- 华为的 OSPF/3/NBR_DOWN_REASON 等，见 sql/log_config.txt 第 727-738 行）
-- 现网还没进缺口清单，出现时按同样的 peer 口径补规则归到这两个码
('OSPF_DOWN',      'raise',     'peer',      21600, 1, 'OSPF_UP',
 'OSPF邻居down'),
('OSPF_UP',        'clear',     'peer',      21600, 1, '',
 'OSPF邻居up'),
-- BFD 会话 down/up。本次改动拆出来的独立一对 raise/clear：原来
-- STATE_DOWN 归 BGP_DOWN（借 BGP 的指纹，没有自己的恢复路径）、
-- STATE_UP 归 BFD_SESSION_CHG（过程记录码，关不掉任何行）。
-- 窗口 21600 跟 BGP/OSPF 那两对一致，都是路由邻居类。
-- object_type='peer'，抽 neighbor IP，和 BGP_DOWN/OSPF_DOWN 同一种对象，
-- 所以 STATE_DOWN/STATE_UP 两条正文抽出同一个 IP = 同指纹 = 关得掉
('BFD_DOWN',       'raise',     'peer',      21600, 1, 'BFD_UP',
 'BFD会话down，转发路径探测不通。本次改动从BGP_DOWN拆出来独立成码'),
('BFD_UP',         'clear',     'peer',      21600, 1, '',
 'BFD会话up，按BFD_DOWN的指纹回关'),
-- 二层
('MAC_FLAP',       'stateless', 'mac',       600, 3, '',
 'MAC漂移。阈值3兼做降噪，虚机迁移造成的偶发单次不报'),
('STP_TC',         'stateless', 'interface', 600, 1, '',
 'STP拓扑变更'),
-- 硬件
-- 窗口给 604800(7天)，比其他 raise 类的 6h 长得多：电源/风扇/板卡
-- 坏了要等备件到货加上门，处理周期按天算。同一槽位7天内出两次独立
-- 硬件故障基本不存在，所以放这么长不会把两次事故并成一行
('PSU_FAIL',       'raise',     'slot',      604800, 1, 'PSU_OK',
 '电源/风扇/板卡故障。窗口7天：等备件的周期按天算，短了恢复日志关不掉这行'),
('PSU_OK',         'clear',     'slot',      604800, 1, '',
 '电源/风扇/板卡恢复'),
-- 管理面
('CONFIG_CHG',     'stateless', 'none',      600, 1, '',
 '配置变更'),
('LOGIN_FAIL',     'stateless', 'none',      600, 1, '',
 '登录失败，暴力破解类。2026-12-01起无任何规则指向它（用户要求不看，两条规则已删），这行留着是为了以后重新接时不用再定一遍state/object_type/window'),
-- 噪声码：给它们事件码是为了不混进 UNKNOWN_MNEMONIC 的规则缺口清单，
-- 真正的拦截在 syslog_suppress_rule 配 drop，不靠这里 enabled=0 关
--
-- BFD_SESSION_CHG 已删除（本次改动）：原来接 SESSION_CREATED / REMOVED /
-- MOVED / STATE_UP 四条。STATE_UP 拆去了新的 BFD_UP；CREATED / MOVED 按
-- 用户确认直接进 syslog_black_list 在 L2 拦掉；REMOVED 后来又改回 raise，
-- 落 BFD_DOWN（见 syslog_rule 里 BFD 那节）。这个码已没有任何日志会落上。
-- 线上库是 DELETE 掉这一行（本文件的 INSERT IGNORE 对已存在的行不生效）。
('IF_ATTR_CHG',     'stateless', 'interface', 600, 1, '',
 '速率/双工/流控变化，端口up的伴生日志（一次up刷四条），建议配黑名单'),
-- IF_FLAP 已删除（本次改动）：闪断升级那套（窗口内N次新开告警 -> 升级
-- 成 IF_FLAP、禁止自动恢复、需人工确认）已经从 L7 去掉，现在反复
-- down/up 靠窗口段本身合并成一行（见 pipeline/l7_state_machine.py）。
-- 没有任何一层会产生这个码，而它 clear_code 是空的又不是 stateless，
-- 万一历史上产生过就是一行永久 open 且无法自动恢复的告警。
-- 代价：历史 alarm_list 里如果还有 IF_FLAP 行，查事件属性会查不到
-- （只影响看板展示属性，不影响行本身的数据）
-- 加密许可带宽饱和：撞 securityk9 的 85Mbps 上限。是容量项不是网络故障，
-- 定级表里配了 ignore 不开告警，但日志照样解析归档。窗口给长，
-- 因为持续发的时候按 300s 切段会产生大量碎窗口
('CRYPTO_BW',       'stateless', 'none',      3600, 1, '',
 'Cisco加密功能吞吐撞上license带宽上限。容量问题走license审计，不进告警'),
-- 光模块电流/光功率越限：劣化前兆，没有标准clear写法，配 stateless
('SFP_HEALTH',      'stateless', 'interface', 1800, 1, '',
 '光模块电流/光功率告警，模块劣化前兆。沿用光模块告警窗口给长，避免抖动刷量'),
-- H3C Comware9 的光模块 warning 档。和 SFP_HEALTH 分开：这边有明确的
-- OPTICAL_WARNING_CLEAR 可以回关，配 raise/clear；SFP_HEALTH 是 stateless，
-- 并进去就没法回关了。定级表里配 ignore，原因见定级行注释
('SFP_WARN',        'raise',     'interface', 1800, 1, 'SFP_WARN_CLEAR',
 'H3C光模块warning档越限（电压/温度/收光/偏流）。只归档不告警，真故障看OPTICAL_ALARM和IF_DOWN'),
('SFP_WARN_CLEAR',  'clear',     'interface', 1800, 1, '',
 'H3C光模块warning档恢复，按SFP_WARN的指纹回关'),
-- 全部AAA服务器无响应。没有显式恢复日志（下次认证成功不会提这次失败），
-- 配stateless。object_type用none：正文不带服务器地址，对象没法归一
('TACACS_FAIL',     'stateless', 'none',      600,  1, '',
 'TACACS/AAA认证服务器全部无响应，影响新登录/新认证，现有会话不受影响'),
-- VLAN因对端配置问题被挂起（样例原因是对端Peer-link不允许该VLAN），
-- 是二层转发异常，没有稳定的恢复日志格式，配stateless
('VLAN_SUSPENDED',  'stateless', 'interface', 600,  1, '',
 'VLAN因配置冲突(如对端Peer-link不允许)被挂起，该VLAN在此接口上停止转发'),
-- 设备主动重启，运维应该知道（区分于被动failover/宕机）
('DEVICE_REBOOT',   'stateless', 'none',      600,  1, '',
 '设备收到重启指令后主动重启，留痕用于区分计划内/计划外操作'),
-- 接口输出丢包超阈值/恢复到阈值内，两条stateless各自独立，不配
-- raise/clear对——阈值型告警反复跨越门限会产生大量碎片化的
-- raise/clear，不如都当成状态播报处理
('PKT_DISCARD',     'stateless', 'interface', 600,  1, '',
 '接口输出丢包超过/恢复到日志阈值，转发质量劣化信号'),
-- PoE / 风扇 / 杂项。全部 stateless：这批日志没有一个有可靠的恢复日志，
-- 配 raise 会开出永远关不掉的告警（DEV/4/FAN 尤其明显，20 分钟刷 30 条）。
-- 窗口按日志自身的重复节奏给，不统一用 300s
('POE_PD_CHG',        'stateless', 'interface', 600,   1, '',
 'PoE终端插拔。办公网日常行为，定级配ignore，留日志回溯AP/话机掉线时间'),
-- 和 PSU_FAIL 分开：那个码配了 clear_code=PSU_OK，而思科这条没有恢复日志，
-- 混进去会让 PSU_FAIL 的恢复配对出错
('FAN_LOW_RPM',       'stateless', 'slot',      3600,  1, '',
 '风扇转速过低，其余风扇已升速补偿。是备件工单不是故障告警'),
-- MAC_FLAP_SUPPRESS 已废弃，SECE/4/UCSUPPRESS（限速开始）改归 MAC_FLAP，
-- 对象填接口名（正文没有MAC地址，只能用这个）。见下方 syslog_rule 的改动，
-- 以及 syslog_severity_rule 里对应那条P2定级规则也已删除
('MAC_FLAP_RECOVER',  'stateless', 'none',      600,   1, '',
 'MAC漂移检测恢复。MAC_FLAP是stateless、静默即恢复，这条只用于回溯环路何时消失'),
('BUFFER_THRESHOLD',  'stateless', 'slot',      3600,  1, '',
 'Nexus缓存池超90%水线。微突发征兆，容量项走容量审计，不进告警'),
('DHCP_TIMEOUT',      'stateless', 'interface', 600,   1, '',
 '设备自身DHCP客户端超时拿不到地址，管理面可能失联'),
('CERT_EXPIRED',      'stateless', 'none',      86400, 1, '',
 '设备本地证书已过期，影响HTTPS管理/802.1X，按天提醒'),
('CLOCK_CHG',         'stateless', 'none',      3600,  1, '',
 '系统时钟变更。NTP对时的正常结果，定级配ignore'),
('NTP_DROP',          'stateless', 'none',      3600,  1, '',
 'NTP丢弃私有模式报文，公网扫描打上来的。安全侧信息，不是网络故障'),
-- 温度异常。三家厂商 15 条 mnemonic 收敛成一对 raise/clear。
--
-- 为什么不按 minor/major 拆成两个事件码：华三和华为各自只有一条恢复
-- mnemonic（DEV/5/TEMPERATURE_NORMAL、ENTITYTRAP/4/ENTITYBRDTEMPRESUME），
-- 不区分是从哪个级别恢复的。拆开之后 clear_code 只能挂给其中一个
-- （syslog_event 的 clear_code 反查表不允许一个恢复码对应两个故障码，
-- 加载时会打 error），另一个就永远关不掉。
--
-- object_type=none：不抽对象，一台设备一条温度告警。
-- 同一块板多个传感器同时超限收敛成一条，不会一个传感器一条。
--
-- window 3600：现网 rsw1_mdu15_prod_dc07_m01 的 Back 传感器常年贴着
-- 45 度线上下晃（46 报、44 恢复），一天一对。给长窗口避免碎窗口。
('TEMP_ALARM', 'raise', 'none', 3600, 1, 'TEMP_OK',
 '温度异常，需要IDC介入。三家厂商的温度告警/高温/严重告警都归这里'),
('TEMP_OK',    'clear', 'none', 3600, 1, '',
 '温度恢复，按TEMP_ALARM的指纹回关告警'),
-- M-LAG（H3C 的 vPC）keepalive 链路状态。object_type=none：正文一个可变
-- 字段都没有（"Keepalive link came up." 就这一句），一台设备一条。
-- keepalive 是每台设备一条，不抽对象也不会串。
--
-- 只配 UP 等于配一个没有 raise 的 clear，所以成对配。但 DOWN 侧的
-- mnemonic 名是按 UP 对称推的，现网和设备 logbuffer 里都没有样本，
-- 见 syslog_rule 里那条规则的注释。
('MLAG_KEEPALIVE_DOWN', 'raise', 'none', 3600, 1, 'MLAG_KEEPALIVE_UP',
 'M-LAG keepalive链路down。冗余降级：业务还靠peer-link转发，但此时peer-link再断就会双主'),
('MLAG_KEEPALIVE_UP',   'clear', 'none', 3600, 1, '',
 'M-LAG keepalive链路恢复，按MLAG_KEEPALIVE_DOWN的指纹回关'),
-- TCAM 资源水线。不抽对象，一台设备一条。
--
-- stateless 不配 raise：没有恢复日志 —— TCAM 用量降下来设备不会打
-- "已恢复"，配成 raise 会开出永远关不掉的告警。
--
-- window 86400：只在跨阈值时报，不周期刷（现网 8 台各 1 条）。
-- 一天一条足够，再短会让同一次配置下发拆成多条。
--
-- threshold 1：第一条就要报。这是 TCAM 满之前唯一的预警，
-- 攒阈值等于把预警往后推。
('TCAM_THRESHOLD', 'stateless', 'none', 86400, 1, '',
 'ACL/QoS的TCAM用量超水线。满了之后改ACL可能编程失败，接口落default ACL'),
-- 配置复制失败。stateless 不配 raise/clear：失败是瞬时事件，没有恢复
-- 日志（不会有"配置复制成功了"的补发），下一次配置变更如果成功也不会
-- 回头确认上一次失败的后果，所以用窗口计数即可。
-- threshold=1：第一条就报，配置没持久化到flash是真风险（下次重启会丢
-- 最近的配置变更），不该攒。window 给600秒，避免同一轮保存操作里
-- 多次重试失败被拆成好几条
('CONFIG_WRITE_FAILED', 'stateless', 'none', 600, 1, '',
 '配置复制/保存失败(SYSMGR-3-CFGWRITE_FAILED)。running-config未持久化到flash，重启会丢最近变更'),
-- 接口CRC错误率超阈值/恢复。和TEMP_ALARM/TEMP_OK同一个raise/clear模式：
-- 华为这条mnemonic本身就是active/clear成对打的，直接配对能让L7正确处理
-- "同一个口反复抖"的情况——600秒内的多次active/clear落在同一个窗口段里，
-- 看板上是一行、counter看得出抖了多少条（见pipeline/l7_state_machine.py）。
-- 这正是CRC错误典型的"光模块劣化/网线接触不良反复触发阈值"场景，
-- 不该把每次单独当一条新告警看
('CRC_ERROR', 'raise', 'interface', 21600, 1, 'CRC_ERROR_CLEAR',
 '接口CRC错误率超阈值。通常是光模块劣化/网线问题/双工不匹配，需查物理层。窗口6h同IF_DOWN，换模块/改线的处理周期'),
('CRC_ERROR_CLEAR', 'clear', 'interface', 21600, 1, '',
 'CRC错误率恢复，按CRC_ERROR的指纹回关告警'),
-- 非认证/不支持的光模块（cisco_nx 两条 mnemonic，现网量第一第二）。
-- 和 SFP_HEALTH 分开：那个是 DDM 读数越限（模块在劣化），这个是
-- "模块型号设备不认"，链路可能根本起不来，也可能跑得好好的只是没过
-- 兼容性认证。两件事混在一个码里，看板上分不清该换模块还是该查资产。
--
-- stateless：没有恢复日志（换成原厂模块设备不会打"现在支持了"）。
-- window 1800 沿用 SFP_HEALTH：模块类日志插一次刷好几条，窗口给长。
-- 定级配 ignore，理由见定级表那行
('SFP_UNQUALIFIED',  'stateless', 'interface', 1800, 1, '',
 '光模块非原厂/不支持。和SFP_HEALTH分开：那个是DDM读数越限(劣化)，这个是型号不被认(资产问题)'),
-- 内核级故障：soft lockup（某个 CPU 核被内核态任务卡住不放，样例是
-- kworker/2 卡 22 秒）或 kernel panic - not syncing。控制面真卡死，
-- 期间协议报文收发都可能超时。
--
-- object_type=none 不抽 CPU 号：一次 lockup 常连带几个核一起报，
-- 抽 CPU#N 会把一次故障拆成好几条告警。一台设备一条就够。
-- stateless：内核不会打"恢复了"，靠窗口静默自动恢复。
-- window 3600：一次 panic 会连着打好几条（BUG: soft lockup / Kernel panic /
-- END: PANIC REPORT GENERATED），给长避免同一次故障拆成多段
('KERNEL_FAULT',     'stateless', 'none',      3600, 1, '',
 '内核级故障：soft lockup(某CPU核被卡住不放)或kernel panic/hung tasks。控制面卡死，期间协议报文可能超时'),
-- 源MAC和本地 IP 冲突（实体 IP 或 VRRP/HSRP 虚拟 IP 都算）。
-- object_type=none、object_regex留空：按用户要求不拆VLAN/port-channel、
-- 也不抽冲突的 IP，一台设备一次冲突算一条，不按接口拆成多条（一次冲突
-- 可能牵连多个port-channel成员口分别触发）。
-- stateless：没有对应的恢复日志
('ARP_VADDR_CONFLICT', 'stateless', 'none',    600,  1, '',
 '源MAC地址和本地IP(实体或VRRP/HSRP虚拟)冲突，真实检测结果而非周期性提示'),
-- 华为CPU保护策略生效丢包，正文带Queue0~3各自的DropNumber，是具体
-- 检测结果。和PKT_DISCARD（接口转发丢包）不是同一层面，不并入：
-- 那个是转发面输出丢包，这个是控制面CPU队列丢包，两者可能同时发生
-- 但原因不同。object_type=none：正文没有接口信息，只有槛位SlotId
('CPU_QUEUE_DROP',    'stateless', 'none',      600,  1, '',
 '华为CPU保护策略生效丢包，正文含逐队列DropNumber。P3+ignore，留痕排障用');

-- ============================================================
-- 种子数据：事件定级
--
-- 现网 20 个事件码里 14 个是 P3，所以用"一条全局兜底 + 只给非 P3 的码
-- 写行"的写法，10 行覆盖全部，而不是一码一行写 20 行。
-- 新增事件码不写行就是 P3 —— 方向是安全的，宁可级别偏低也不要误报 P1。
--
-- IF_DOWN 的候选链（priority 升序，首条命中即停）：
--     corp rsw -> csw -> rsw -> IF_DOWN 默认 -> *
-- IF_UP 这类没写专门行的，直接落最后那条 '*'。
--
-- 调级别就在这张表加一行，不用动 syslog_event。
-- ============================================================
INSERT IGNORE INTO syslog_severity_rule
    (event_code, ip_reg, sysname_reg, severity, action, priority, descr)
VALUES
-- 判据最窄的排最前：corp 职场接入口 down 不开告警。
-- severity 填 3 只是占位，action=ignore 时级别不参与告警
('IF_DOWN',  '', '^rsw.*corp', 3, 'ignore', 10,
 'corp职场接入口down不告警。单机柜接入无冗余设计，掉口影响面已知且有人值守'),
-- 同一个 IF_DOWN，核心和接入不是一个量级
('IF_DOWN',  '', '^csw',       1, '',       50,
 '核心口down升P1。csw是内网网段网关，掉口等于整个网段断'),
('IF_DOWN',  '', '^rsw',       3, '',       50,
 '接入口down降P3。rsw是ToR，掉口影响一个机柜，有冗余时业务无感'),
-- 各事件码的默认级别，没有设备判据
('IF_DOWN',  '', '',           2, '',       100, '端口down的默认级别。聚合口全断已并入IF_DOWN，所以这条也盖住port-channel'),
-- LAG_DOWN 的定级规则已删除（本次改动），聚合口全断并入IF_DOWN后跟
-- 上面那套 IF_DOWN 的阶梯走。原来这里是"不分角色都是P1"
('BGP_DOWN', '', '',           1, '',       100, 'BGP邻居down'),
-- BGP_MD5_SET_FAILED 给 P2：这条路径上 ADJCHANGE 可能根本不发（邻居从来
-- 没起来过，不存在 Up->Down 的跃变），没有 BGP_DOWN 兜底。但它本身不是
-- 链路中断，所以不跟 BGP_DOWN 一样给 P1
('BGP_MD5_SET_FAILED', '', '', 2, '',       100, 'BGP MD5口令下发失败的默认级别。会话因此起不来时没有ADJCHANGE兜底，给P2'),
('OSPF_DOWN','', '',           1, '',       100, 'OSPF邻居down'),
-- BFD_DOWN 给 P2 不给 P1：BFD 探测不通的后果通常由 BGP_DOWN（P1）顶在
-- 前面报出来，这里再给 P1 等于同一次链路故障出两条 P1。但也不降到全局
-- 兜底的 P3 —— 转发路径探测不通是真故障，而且 BFD 不一定只给 BGP 用
-- （现网样例挂在 Vlan101/103/105/107 这些 SVI 上）。
-- 要改成和 BGP_DOWN 齐平就把 severity 改 1
('BFD_DOWN', '', '',           2, '',       100, 'BFD会话down。给P2不给P1：后果通常由BGP_DOWN顶在前面报'),
-- keepalive 断了业务还在转（peer-link 还通），是冗余降级不是中断，所以
-- 不给 P1。但也不能 ignore：此时 peer-link 再断就会双主，是真实风险
('MLAG_KEEPALIVE_DOWN', '', '', 2, '',      100, 'M-LAG keepalive链路down。给P2：业务未断但失去双主保护，peer-link再断就裂脑'),
-- 按网段定级：测试网段的漂移不用按生产环境的级别看
-- 职场设备的 MAC 漂移不告警。priority=10 必须小于下面测试网段那条（50），
-- 否则 corp 职场里恰好落在 10.19.9.x 的设备会先命中那条被降成 P3 正常告警。
-- sysname_reg 用不带锚的 'corp' 走 re.search，子串命中即可 ——
-- 职场里不只有 rsw，asw/csw 也要盖住，'^rsw.*corp' 会把它们漏掉
('MAC_FLAP', '', 'corp',                   3, 'ignore', 10,
 '职场设备MAC漂移不告警。无线漫游/终端换口天天发生，不是故障'),
('MAC_FLAP', '^10[.]19[.]9[.]', '',         3, '',       50,  '测试网段的MAC漂移降P3'),
('MAC_FLAP', '', '',           2, '',       100, 'MAC漂移'),
('PSU_FAIL', '', '',           2, '',       100, '电源/风扇/板卡故障'),
-- IF_FLAP 的定级规则已删除（本次改动），和 syslog_event 里那一行一起删：
-- 闪断升级已从 L7 去掉，不会再有事件落到这个码上
-- 加密许可带宽饱和：撞 securityk9 的 85Mbps 上限。这是容量项，不是网络故障，
-- 照常解析归档但不进告警列表。没配成黑名单是因为这条本身有信息量 ——
-- 某天真出现 IPsec 会话建不起来时要回溯它到底什么时候开始撞的
('CRYPTO_BW', '', '',          3, 'ignore', 100,
 '加密吞吐撞license带宽上限，容量项非网络故障，不开告警'),
-- PoE / 风扇 / 杂项的定级：5 个 ignore + 4 个正常告警。
--
-- 宁可配 ignore 也不配黑名单，判断同 CRYPTO_BW —— 这几个码的日志本身
-- 有回溯价值。PoE 插拔用来回答"这个 AP 是什么时候掉的"，缓存水线用来
-- 回答"丢包投诉那天缓存撞没撞顶"。L2 丢掉之后这些问题就查不了了。
-- 真正毫无价值的才配黑名单（那两条 PoE 功率回显）。
--
-- 四条正常告警里没有 P1：这批都不是"业务已经断了"的事件
('POE_PD_CHG',        '', '', 3, 'ignore', 100,
 'PoE终端插拔是办公网日常行为，不告警。留日志回溯AP/话机掉线时间'),
('BUFFER_THRESHOLD',  '', '', 3, 'ignore', 100,
 'Nexus缓存水线属容量项，走容量审计。留日志用于回溯丢包投诉'),
-- 配ignore的依据是查过设备实测值，不是因为它叫warning：
-- 10.26.252.14 的 400GE1/0/57 报"voltage too high"，现场读数 3.39V，
-- 告警门限 3.53V、预警门限 3.47V，都没越；温度 51℃ 对 75/70℃ 同理，
-- display transceiver alarm 回 None。而且 50 秒后就打 CLEAR，值一个字没变。
-- 10/27 的 400GE1/0/60 是同一套路（3.33V/47℃，50秒自清）。
-- 即固件在 DDM 位上误置了一下，正文照搬，不是真越限。开告警就是误报。
-- 归档保留是为了回溯模块劣化趋势——真越限会同时打 OPTMOD/2/OPTICAL_ALARM
('SFP_WARN',          '', '', 3, 'ignore', 100,
 'H3C光模块warning档现网实测是固件误报（值未越限、50秒自清），只归档不告警'),
('SFP_WARN_CLEAR',    '', '', 3, 'ignore', 100,
 '恢复类日志，回关用，不单独告警'),
('MAC_FLAP_RECOVER',  '', '', 3, 'ignore', 100,
 '恢复类日志，MAC_FLAP本身stateless静默即恢复，不需要告警'),
('CLOCK_CHG',         '', '', 3, 'ignore', 100,
 'NTP对时的正常结果，不告警'),
('NTP_DROP',          '', '', 3, 'ignore', 100,
 '公网NTP扫描，安全侧信息非网络故障，不告警'),
('FAN_LOW_RPM',       '', '', 3, '',       100,
 '风扇待更换，是备件工单。给P3不给P2：其余风扇已升速补偿，不会立即过温'),
('TACACS_FAIL',       '', '', 2, '',       100,
 '全部AAA服务器无响应，影响新登录。给P2：现有会话不受影响，不是立即业务中断'),
('DHCP_TIMEOUT',      '', '', 3, '',       100,
 '设备自身管理地址拿不到。真失联轮询监控会先报，这条只用于定位原因'),
('CERT_EXPIRED',      '', '', 3, '',       100,
 '证书已过期，影响HTTPS管理/802.1X。按天提醒，不是紧急故障'),
-- 温度异常。老系统等级是"提示"，对应 P3；action 留空=正常告警，不是 ignore。
-- 全网生效（老系统设备组是"所有设备"），职场和机房都报 —— 温度是硬件问题，
-- 不像端口/MAC 那样分职场机房。
-- 恢复事件 TEMP_OK 不写专门行，落全局兜底的 '*'（P3 正常告警）
('TEMP_ALARM',        '', '', 3, '',       100,
 '温度异常，需要IDC介入。老系统等级"提示"，全网生效'),
-- TCAM 水线。给 P2 不是 P3：它是"下次改 ACL 可能把整个 VLAN 拒掉"的预警，
-- 比一般容量项要紧。现网 10.39.232.x 那 8 台 RACL 已到 95.31%
-- （488/512，只剩 24 条余量），而且 Default ACL=DENY、Atomic Update=DISABLED，
-- 真在余量不够时改 ACL，编程失败会落到 default deny。
-- 不配 ignore：这是满之前唯一的预警，压掉就没有第二道提示了
('TCAM_THRESHOLD',    '', '', 2, '',       100,
 'TCAM用量超水线。满了改ACL可能编程失败落default deny，需清理ACL或重划TCAM'),
-- 职场设备的速率/双工/流控变化不告警。
-- sysname_reg 用不带锚的 'corp' 而不是 '^rsw.*corp'：职场里不只有 rsw，
-- asw1_corp_ts_m20 / csw1_corp_hz_m09 这些都要盖住，而 ^rsw 开头的写法
-- 把它们漏在外面。sysname_reg 走 re.search，子串命中即可。
--
-- IF_ATTR_CHG 本来就是端口 up 的伴生日志（一次 up 刷速率/双工/收发流控
-- 四条），职场终端每天插拔，这四条跟着刷。没写专门规则之前它落全局兜底
-- 的 '*'（P3、正常告警），现网样本里是量最大的事件码。
--
-- 没配黑名单的理由同其他 ignore 项：日志留着能回答"这个口是不是协商到了
-- 100M"。真要彻底不解析，配 syslog_black_list 的 ETHPORT-5-SPEED 那几条。
--
-- priority 给 50 不给 100：留出 100 这一档，以后要给非职场的 IF_ATTR_CHG
-- 配默认级别时直接加一行 sysname_reg 为空的，不用再动这一行
('IF_ATTR_CHG',       '', 'corp', 3, 'ignore', 50,
 '职场设备的速率/双工/流控变化不告警。终端每天插拔，是端口up的伴生日志'),
-- 配置复制失败：P2。配置没持久化到flash不是"当下的网络故障"（业务没受
-- 影响），但比P3默认级别更值得立即看——下次设备重启/断电会丢最近的
-- 配置变更，而这种事后面很难补救
('CONFIG_WRITE_FAILED', '', '', 2, '', 100,
 '配置复制/保存失败。running-config未持久化，重启会丢最近变更，建议尽快核实并重新保存'),
-- 接口CRC错误率超阈值：P2。CRC错误通常是光模块劣化/网线问题/双工不
-- 匹配，不是链路直接中断（不到P1的紧急程度），但要能被看到及时排查物理层
('CRC_ERROR', '', '', 2, '', 100,
 '接口CRC错误率超阈值。光模块劣化/网线问题/双工不匹配的典型信号，需排查物理层'),
-- 光模块非原厂/不支持：配 ignore，只归档不告警。判断同 OPTMOD/4/PHONY_MODULE
-- （那条是直接拉黑的 H3C 对应写法）—— 设备声明不保证兼容性，但模块在跑着，
-- 不是"当下的网络故障"，没有人会半夜起来换一颗能用的模块。
--
-- 没配黑名单而是配 ignore：这是资产信息，有回溯价值。哪天这个口出
-- 丢包/闪断，第一个该排除的嫌疑就是这颗非认证模块，日志拦掉就查不了了。
-- 现网量 21+19=40 条是缺口清单里最大的两项，正常告警会直接刷满看板
('SFP_UNQUALIFIED',   '', '', 3, 'ignore', 100,
 '光模块非原厂/不支持。设备不保证兼容性但链路在跑，不是即时故障。留日志用于回溯该口丢包/闪断时的模块嫌疑'),
-- 内核 soft lockup：P2。控制面被卡住期间协议报文收发可能超时，
-- 但业务转发走硬件转发表、不经 CPU，所以不是 P1 的"业务已中断"。
-- 不配 ignore：这是设备自身要出问题的信号，7 条集中在少数几台，
-- 反复出现就该报修或升级版本
('KERNEL_FAULT',      '', '', 2, '',       100,
 '内核soft lockup / kernel panic hung tasks。给P2：控制面卡死但硬件转发不受影响，反复出现需报修/升版本'),
-- CPU保护策略生效丢包，正文没有数值越限判断依据（没有阈值/利用率可比对），
-- 只是策略生效留痕，配ignore，留痕用于后续排障时回查CPU是否被打满过
('CPU_QUEUE_DROP',     '', '', 3, 'ignore', 100,
 '华为CPU保护丢包。设备自身保护机制生效的记录，非业务故障信号，留痕用于回溯'),
-- 全局兜底。唯一允许匹配全网所有事件的规则，删了会打 error
('*',        '', '',           3, '',       999,
 '全局兜底。没写专门规则的事件码都是P3，加载时查不到这行会打error');

-- 停用示例：加载时被 enabled 过滤掉，验证开关。恢复事件没有升 P1 的道理，
-- 这行只是为了验证 enabled=0 的规则不会生效才留着
INSERT IGNORE INTO syslog_severity_rule
    (event_code, ip_reg, sysname_reg, severity, action, priority, enabled, descr)
VALUES
('BGP_UP', '', '', 1, '', 50, 0, '停用示例：恢复事件没有升 P1 的道理，留着验证 enabled');

-- ============================================================
-- 种子数据：L3 匹配规则
--
-- 只放已经对着现网日志核对过的几条，用来验证三件事：
--   1. 多条 mnemonic 归一个 event_code，且抽出同一个对象
--   2. 同一 mnemonic 多个 event_code，靠 body_match 分开
--   3. vendor='*' 覆盖各家写法一致的事件
--
-- 现网规则按 UNKNOWN_MNEMONIC 的缺口清单逐批补。
--
-- 两个坑写在这里，补规则时照着避：
--   * object_regex 跑在整段正文上（含 %MNEMONIC: 前缀），不能用 ^ 锚定，
--     否则抓到的是 mnemonic 自己
--   * body_match 必须抄现网正文的原字符串，不能按手册写法臆造。
--     H3C 是 "changed to down."，华为是 "turned into DOWN state."，
--     两家写法不同，配错了整条规则不命中
-- ============================================================
INSERT IGNORE INTO syslog_rule
    (vendor, mnemonic, match_type, pattern, body_match,
     event_code, object_regex, priority, descr)
VALUES
-- NX-OS 物理口 down：两种正文格式。IF_DOWN 的接口名后面跟逗号，
-- LINK_FAILURE 跟空格再跟 (description:...)。字符类同时排掉空格/逗号/左括号，
-- 一套正则吃下两种正文，且绝不会把 description 里的内容当接口名
('cisco_nx', 'ETHPORT-5-IF_DOWN', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface Ethernet1/38, changed state to down'),
('cisco_nx', 'ETHPORT-5-IF_DOWN_LINK_FAILURE', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface Ethernet1/6 (description:pT:xxx) is down (Link failure)'),
-- errdisable保护性关闭：端口闪断太多次被硬件自动关掉，归IF_DOWN——
-- 窗口内的多次down会和这条一起落在同一个窗口段里，看板上是一行、
-- counter 看得出抖了多少条日志
('cisco_nx', 'ETHPORT-5-IF_DOWN_ERROR_DISABLED', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface Ethernet1/12 (description:18F_PC_D) is down (Error disabled. Reason:Too many link flaps)'),
-- errdisable恢复，和上面成对，归IF_UP
('cisco_nx', 'ETHPORT-5-IF_ERRDIS_RECOVERY', 'exact', '', '',
 'IF_UP', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface Ethernet1/12 is being recovered from error disabled state (Last Reason:Too many link flaps)'),
-- 子接口因父接口down而down，归IF_DOWN。对象仍提取子接口本身
-- (Ethernet1/52.100)，不是父接口——排查要看的是这个子接口
('cisco_nx', 'ETHPORT-5-IF_DOWN_PARENT_DOWN', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface Ethernet1/52.100 (description:pT:ccn2_dc07) is down (Parent interface is down)'),
('cisco_nx', 'ETHPORT-5-IF_DOWN_NONE', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface port-channel1000 is down (None)'),
('cisco_nx', 'ETHPORT-5-IF_DOWN_CFG_CHANGE', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface Ethernet1/1 (description:) is down(Config change)'),
-- 人工 shutdown / no shutdown 一对，归 IF_DOWN / IF_UP。和上面
-- CFG_CHANGE 同性质（都是运维操作而非故障），但口确实不转发了，所以照样
-- 走告警 —— 办公网那批 rsw 的 IF_DOWN 定级表里本来就配了 ignore。
--
-- 和 IF_HARDWARE 插模块那次的区别：shut/no-shut 是同一个动作的两端，
-- no-shut 回关自己 shut 开的告警是对的。唯一的坑是真链路故障期间有人
-- shut/no-shut 排查，no-shut 会把 LINK_FAILURE 开的告警一起关掉 ——
-- 但链路没真恢复的话设备立刻再打一条 IF_DOWN_LINK_FAILURE 重新开，
-- 误关窗口只有几秒，不值得为它拆事件码
('cisco_nx', 'ETHPORT-5-IF_DOWN_ADMIN_DOWN', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface Ethernet1/33 (description:9F_meeting) is down (Administratively down)'),
('cisco_nx', 'ETHPORT-5-IF_ADMIN_UP', 'exact', '', '',
 'IF_UP', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface Ethernet1/33 is admin up .，按IF_DOWN的指纹回关'),
-- 光模块在位状态变化。现网成对出现：No-Transceiver(拔模块) 7 条 +
-- 25G(插回去) 7 条，所以不能整条 mnemonic 归 IF_DOWN，否则插模块也开 down 告警。
--   拔模块 -> IF_DOWN。和同时打的 ETHPORT-5-IF_DOWN 同对象同指纹，合成一条告警
--   插模块 -> IF_ATTR_CHG(stateless)。插上模块不等于链路起来(可能没插纤)，
--           不能用它回关 IF_DOWN；真正的回关走 vendor='*' 的 ETHPORT-5-IF_UP
('cisco_nx', 'ETHPORT-5-IF_HARDWARE', 'exact', '', 'No-Transceiver',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 10,
 'Interface Ethernet1/4, hardware type changed to No-Transceiver，模块被拔掉'),
('cisco_nx', 'ETHPORT-5-IF_HARDWARE', 'exact', '', '',
 'IF_ATTR_CHG', 'Interface\\s+([^\\s,(]+)', 200,
 'hardware type changed to 25G，模块插回去。兜底行不写body_match，以后出现40G/100G等写法一样命中'),
-- 链路协议层。vendor 从 cisco_nx 放宽成 '*'（2026-12-20 改动）：现网
-- IOS 设备也发这条，正文和 NX-OS 一字不差（只是接口名写
-- GigabitEthernet0/0 而不是 Ethernet1/38），原来的正则直接能抽。
-- 收窄在 cisco_nx 的代价是 IOS/IOS-XE 那批全落 UNKNOWN_MNEMONIC。
-- 改 vendor 等于改匹配身份（在 uniq_match 五列里），线上走 UPDATE 不是
-- INSERT，rule_id 不变；NX-OS 侧不回归，candidates() 在厂商专属表查空时
-- 会退 ('*', mnemonic)
('*', 'LINEPROTO-5-UPDOWN', 'exact', '', 'changed state to down',
 'IF_DOWN', 'on Interface\\s+([^,\\s]+),', 100,
 'Line protocol on Interface Ethernet1/38, changed state to down（IOS写GigabitEthernet0/0，同正则）'),
('*', 'LINEPROTO-5-UPDOWN', 'exact', '', 'changed state to up',
 'IF_UP', 'on Interface\\s+([^,\\s]+),', 100,
 'Line protocol up'),
-- IOS 物理层，和上面 LINEPROTO-5-UPDOWN 是同一次翻动的两条日志：现网
-- 23:51:50 打 LINEPROTO(协议层)、23:51:51 打 LINK-3(物理层)，都指
-- GigabitEthernet0/0。归同一个事件码、两条抽出同一个接口名 -> 同指纹 ->
-- 一次翻动只出一条告警。和 cisco_nx 的 ETHPORT-5-IF_DOWN + LINEPROTO、
-- h3c 的 IFNET/3/PHY_UPDOWN + IFNET/5/LINK_UPDOWN 是同一个套路。
--
-- object_regex 不能沿用 LINEPROTO 那条的 'on Interface\s+' —— 本条正文
-- 没有 'on'，接口名直接跟在 'Interface ' 后面，用的是 ETHPORT-5-IF_DOWN
-- 那套字符类（排掉空格/逗号/左括号）。
--
-- vendor 用 '*'：发这条的设备在 devices.vendor 里登记成 cisco_ios 还是
-- cisco_xr 未确认，写死一个万一对不上就是哑火。误命中风险为零 ——
-- IOS-XR 的同类拼成 PKT_INFRA-LINK-3-UPDOWN（log_config.txt 第14行），
-- 剥出来是另一个 mnemonic，落不到这行。
--
-- LINK-5-CHANGED（管理态 down）本批不配，没拿到现网样例。它不会误命中
-- 下面这行：mnemonic 不同，且正文是 'changed state to administratively
-- down'，中间插了词，不含 'changed state to down' 这个连续子串
('*', 'LINK-3-UPDOWN', 'exact', '', 'changed state to down',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface GigabitEthernet0/0, changed state to down。与同秒的LINEPROTO-5-UPDOWN同指纹，合成一条告警'),
('*', 'LINK-3-UPDOWN', 'exact', '', 'changed state to up',
 'IF_UP', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface GigabitEthernet0/0, changed state to up，按IF_DOWN的指纹回关'),
('cisco_nx', 'ETH_PORT_CHANNEL-5-PORT_DOWN', 'exact', '', '',
 'IF_DOWN', ':\\s+(\\S+)\\s+is\\s+down', 100,
 'port-channel38: Ethernet1/38 is down。对象是成员口，不是LAG'),
('cisco_nx', 'ETH_PORT_CHANNEL-5-PORT_UP', 'exact', '', '',
 'IF_UP', ':\\s+(\\S+)\\s+is\\s+up', 100,
 'port-channel3: Ethernet1/3 is up。和PORT_DOWN成对，对象是成员口'),
-- 成员口被suspend（LACP协商不成/配置不一致/vPC一致性检查失败），归IF_DOWN：
-- 口已经不转发流量了。对象是成员口，和PORT_DOWN/PORT_UP一致。
-- 正文把接口名重复了两遍（'Ethernet1/37: Ethernet1/37 is suspended'），
-- 不数冒号、直接按'名字+is suspended'的固定词形提取，避开FOP_CHANGED踩过的
-- 前导裸冒号坑。恢复侧由 PORT_UP / ETHPORT-5-IF_UP 接住（同抽成员口，同指纹）
('cisco_nx', 'ETH_PORT_CHANNEL-5-PORT_SUSPENDED', 'exact', '', '',
 'IF_DOWN', '(\\S+)\\s+is\\s+suspended', 100,
 'Ethernet1/37: Ethernet1/37 is suspended，成员口被挂起不转发，已并入IF_DOWN'),
-- 聚合口全断：FOP_CHANGED 的 'to none' 才是全断，priority 小的先判。
-- 原来靠"冒号+空格+名字+冒号"定位LAG名(':\\s+(\\S+?):')，行首有孤立
-- 冒号杂质时会提前命中mnemonic自己尾部的冒号，把alarm_object抽成了
-- mnemonic本身（现网实例：": ...%ETH_PORT_CHANNEL-5-FOP_CHANGED: ..."
-- 这种带前导裸冒号的报文）。直接按'port-channelN'这个固定词形提取，
-- 不依赖冒号位置，更稳。
--
-- ===== LAG_DOWN 已并入 IF_DOWN（本次改动）=====
-- 原来聚合口全断走独立的 LAG_DOWN（不分设备角色都是P1）。并入的理由：
--   1. LAG_UP 在 syslog_rule 里没有任何规则会产生它，LAG_DOWN 的告警
--      开了就永久关不掉（扫描确认 0 条规则）
--   2. 并入 IF_DOWN 后，恢复侧由 vendor='*' 的 ETHPORT-5-IF_UP 接住
--      （'Interface port-channel20 is up' 抽出 port-channel20，和这里
--      抽出的对象格式一致 -> 同指纹 -> 关得掉）
-- 代价（用户已确认接受）：聚合口全断不再能单独定级。severity 规则只
-- 有 (event_code, ip_reg, sysname_reg) 三个维度、没有 object 维度，
-- 所以 port-channel 没法保留 P1，只能跟 IF_DOWN 的阶梯走：
--   csw=P1 / rsw=P3 / corp职场rsw=ignore不告警 / 其他=P2
('cisco_nx', 'ETH_PORT_CHANNEL-5-FOP_CHANGED', 'exact', '', 'to none',
 'IF_DOWN', '(port-channel\\d+)', 10,
 'first operational port changed from Ethernet1/38 to none，最后一个成员没了。已并入IF_DOWN，恢复靠ETHPORT-5-IF_UP'),
-- 非 'to none' 的兜底行，原来归 LAG_MEMBER_CHG，本次改动归 IF_UP。
-- body_match 故意留空、不写成 'from none to'：
--   现网样本只有 'from none to EthernetX'（聚合口从全断恢复），归 IF_UP
--   正是要的结果 —— 和上面那行同一个对象 port-channelN，同指纹，
--   把 'to none' 开的那行 IF_DOWN 关掉。
--   万一出现 'from Ethernet1/38 to Ethernet1/39' 这种成员间切换，落到这行
--   也归 IF_UP：那时聚合口本来就是 up 的，没有 open 的行可关，L7 按
--   "同段内重复 clear"返回 ACTION_NONE，不会误关也不会多插行。
--   写成 'from none to' 反而有害：成员间切换就谁都不命中，掉进
--   UNKNOWN_MNEMONIC 去污染规则缺口清单。
-- 线上库是把原来那行的 event_code 从 LAG_MEMBER_CHG 改成 IF_UP
-- （UPDATE，不是插新行：event_code 不在 uniq_match 里，改向不算新规则）。
('cisco_nx', 'ETH_PORT_CHANNEL-5-FOP_CHANGED', 'exact', '', '',
 'IF_UP', '(port-channel\\d+)', 200,
 'changed from none to Ethernet1/38，第一个可用成员起来了=聚合口恢复。已并入IF_UP，按IF_DOWN的指纹回关'),
('cisco_nx', 'ETHPORT-5-IF_DOWN_PORT_CHANNEL_MEMBERS_DOWN', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+([^\\s,(]+)', 100,
 'Interface port-channel38 is down (No operational members)。已并入IF_DOWN'),
-- Comware / 华为：同一 mnemonic，up/down 只差正文
('h3c', 'IFNET/3/PHY_UPDOWN', 'exact', '', 'changed to down',
 'IF_DOWN', 'interface (\\S+?) changed', 100,
 'Physical state on the interface GigabitEthernet1/0/1 changed to down.'),
('h3c', 'IFNET/3/PHY_UPDOWN', 'exact', '', 'changed to up',
 'IF_UP', 'interface (\\S+?) changed', 100,
 'H3C 物理口 up'),
-- Comware 的链路协议层，和上面 PHY_UPDOWN 是同一次翻动的两条日志：
-- 现网 172.25.1.122 的 GigabitEthernet1/0/23 在 09:19:34 同一秒打了
-- IFNET/3/PHY_UPDOWN（物理层）和 IFNET/5/LINK_UPDOWN（链路协议层）。
-- 归同一个事件码、用同一个 object_regex，两条落同一指纹 -> 一次翻动
-- 只出一条告警。和 cisco_nx 那边 ETHPORT-5-IF_DOWN + LINEPROTO-5-UPDOWN
-- 都归 IF_DOWN 是同一个套路。
--
-- 正文只差一个词（Physical state / Line protocol state），所以
-- object_regex 和 body_match 都能直接沿用 PHY_UPDOWN 那两行
('h3c', 'IFNET/5/LINK_UPDOWN', 'exact', '', 'changed to down',
 'IF_DOWN', 'interface (\\S+?) changed', 100,
 'Line protocol state on the interface GigabitEthernet1/0/23 changed to down.'),
('h3c', 'IFNET/5/LINK_UPDOWN', 'exact', '', 'changed to up',
 'IF_UP', 'interface (\\S+?) changed', 100,
 'Line protocol state on the interface GigabitEthernet1/0/23 changed to up.（现网样本，S5130S/Comware 7.1.070）'),
-- Comware 5.20 的第三套写法（S5120-52SC-HI，比 S5130S 老一代）。
-- 同一个 LINK_UPDOWN 名字，但严重度数字和正文都不一样：
--   Comware 7.1  IFNET/5/LINK_UPDOWN  'Line protocol state on the interface X changed to up.'
--   Comware 5.20 IFNET/3/LINK_UPDOWN  'GigabitEthernet1/0/41 link status is UP.'
-- 数字不同就是两个 mnemonic，dict 查不到彼此，必须各配一套。
-- 正文也完全不同，object_regex 和 body_match 都不能共用 ——
-- 这条的接口名在正文开头、后面跟 'link status is'
('h3c', 'IFNET/3/LINK_UPDOWN', 'exact', '', 'link status is DOWN',
 'IF_DOWN', '(\\S+) link status is', 100,
 'GigabitEthernet1/0/41 link status is DOWN.（现网样本，S5120-52SC-HI/Comware 5.20）'),
('h3c', 'IFNET/3/LINK_UPDOWN', 'exact', '', 'link status is UP',
 'IF_UP', '(\\S+) link status is', 100,
 'GigabitEthernet1/0/41 link status is UP.（现网样本，S5120-52SC-HI/Comware 5.20）'),
-- Comware 的第四套写法，和上面 IFNET/3/LINK_UPDOWN 有三处不一样：
--   1. 严重度数字 4 不是 3
--   2. 分隔符是**空格**不是下划线：'LINK UPDOWN'。strip_mnemonic 的正则
--      在斜杠最后一段碰到空格就截断，实际剥出来是 'IFNET/4/LINK'，
--      所以 mnemonic 只能填到这里（和 DEV/1/FAN、IFNET/4/INTERFACE
--      同一个坑），靠 body_match 认后面的 up/down
--   3. 接口名后面多个冒号：'GigabitEthernet1/0/18: link status is DOWN'
--      上面那两条用的 '(\\S+) link status is' 在这种正文下会把冒号一起
--      抽进对象（抽成 'GigabitEthernet1/0/18:'），所以这里的字符类要
--      排掉冒号，再把冒号写成可选匹配
('h3c', 'IFNET/4/LINK', 'exact', '', 'link status is DOWN',
 'IF_DOWN', '([^\\s:]+)\\s*:?\\s+link status is', 100,
 '%%10IFNET/4/LINK UPDOWN(l):-DevIP=10.39.240.35;   GigabitEthernet1/0/18: link status is DOWN（mnemonic带空格被截断成IFNET/4/LINK）'),
('h3c', 'IFNET/4/LINK', 'exact', '', 'link status is UP',
 'IF_UP', '([^\\s:]+)\\s*:?\\s+link status is', 100,
 '%%10IFNET/4/LINK UPDOWN(l):-DevIP=10.39.240.35;   GigabitEthernet1/0/18: link status is UP（和上面DOWN成对）'),
('huawei', 'IFNET/3/PHY_UPDOWN', 'exact', '', 'turned into DOWN',
 'IF_DOWN', 'interface (\\S+?) has', 100,
 'The interface XGigabitEthernet0/0/1 has turned into DOWN state.'),
('huawei', 'IFNET/3/PHY_UPDOWN', 'exact', '', 'turned into UP',
 'IF_UP', 'interface (\\S+?) has', 100,
 '华为物理口 up'),
-- 华为另一套同义写法（IFADP/IFPDT家族），和 IFNET/3/PHY_UPDOWN 语义一样，
-- 正文句式也一样（'Interface X has turned into DOWN/UP state.'），归同一
-- event_code，object_regex直接沿用
('huawei', 'IFADP/4/PORTDOWNINFO', 'exact', '', '',
 'IF_DOWN', 'Interface\\s+(\\S+?)\\s+has', 100,
 'Interface GigabitEthernet0/0/46 has turned into DOWN state. (Information=...)'),
('huawei', 'IFADP/4/PORTUPINFO', 'exact', '', '',
 'IF_UP', 'Interface\\s+(\\S+?)\\s+has', 100,
 'Interface GigabitEthernet0/0/46 has turned into UP state. (Information=...)'),
('huawei', 'IFPDT/4/IF_STATE', 'exact', '', 'turned into DOWN',
 'IF_DOWN', 'Interface\\s+(\\S+?)\\s+has', 100,
 'Interface GigabitEthernet0/0/46 has turned into DOWN state.'),
('huawei', 'IFPDT/4/IF_STATE', 'exact', '', 'turned into UP',
 'IF_UP', 'Interface\\s+(\\S+?)\\s+has', 100,
 '同PORTDOWNINFO成对的up写法'),
-- 华为 Eth-Trunk 成员口掉线的两条伴生日志，都归 IF_DOWN。
-- 一次成员口 down，rsw1_poe_corp_hz_m11_1.111 同时打三条：
--   IFNET/3/PHY_UPDOWN            物理层（已配，抽 XGigabitEthernet0/0/1）
--   LACP/3/LAG_DOWN_REASON_EVENT  LACP 视角，Reason=PortDown
--   TRUNK/5/MEMBER_DOWN           聚合口视角，Reason=physical status down
--
-- 关键是对象必须抽成**同一个字符串**才能收敛成一条告警：这两条正文的
-- 键值对里 PortName=XGigabitEthernet0/0/1 用的是接口全名，和 PHY_UPDOWN
-- 正文里的 'The interface XGigabitEthernet0/0/1 has turned into DOWN'
-- 抽出来一字不差（已实测）-> 同指纹 -> 一次掉线一行告警、counter=3。
--
-- 这正是 H3C 那条 LAGG/6/LAGG_INACTIVE_PHYSTATE 做不到所以被拉黑的事：
-- 华三的聚合日志写接口缩写名（XGE1/0/49），而 IFNET 那边写全名
-- （Ten-GigabitEthernet1/0/49），两个指纹。华为这边三条写法一致，
-- 所以能并进来。详见 syslog_black_list 里 LAGG 那条的注释。
--
-- 对象抽的是成员口而不是 TrunkName：和 cisco 侧 ETH_PORT_CHANNEL-5-PORT_DOWN
-- 的选择一致（"对象是成员口，不是LAG"），而且抽 Eth-Trunk1 的话和
-- PHY_UPDOWN 就不同指纹了。
--
-- 恢复侧不配：这两条的 up 对端（LAG_UP_REASON_EVENT / MEMBER_UP）现网
-- 还没出现，而 PHY_UPDOWN 的 'turned into UP' 已经能按同指纹回关，
-- 不缺恢复路径。真出现了再按同样的 PortName 正则补两条归 IF_UP 即可
('huawei', 'LACP/3/LAG_DOWN_REASON_EVENT', 'exact', '', '',
 'IF_DOWN', 'PortName=([^,)\\s]+)', 100,
 '(TrunkName=Eth-Trunk1, PortName=XGigabitEthernet0/0/1, Reason=PortDown)。抽成员口全名，与IFNET/3/PHY_UPDOWN同指纹'),
('huawei', 'TRUNK/5/MEMBER_DOWN', 'exact', '', '',
 'IF_DOWN', 'PortName=([^,)\\s]+)', 100,
 '(TrunkName=Eth-Trunk1, PortName=XGigabitEthernet0/0/1, Reason=physical status down)。和LAG_DOWN_REASON_EVENT同一次掉线的另一个视角，同指纹'),
-- 各家写法一致的用 vendor='*' 一行覆盖
('*', 'ETHPORT-5-IF_UP', 'exact', '', '',
 'IF_UP', 'Interface\\s+([^\\s,(]+)', 100,
 '两种正文都有：Interface Eth1/6, operational... 和 Eth1/6 (description:...) is up'),
('*', 'BGP-5-ADJCHANGE', 'exact', '', 'Down',
 'BGP_DOWN', 'neighbor\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'neighbor 172.28.2.133 Down - sent: bfd session down'),
('*', 'BGP-5-ADJCHANGE', 'exact', '', 'Up',
 'BGP_UP', 'neighbor\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'neighbor 172.28.2.133 Up'),
-- ===== OSPF 邻居状态：接上一直空转的 OSPF_DOWN/OSPF_UP（2026-12-20 新增）=====
--
-- 这对事件码在 syslog_event 里早就定好了（raise/clear、object_type='peer'、
-- 窗口 21600），定级表也给了 P1，但在本次改动之前 syslog_rule 里一条规则
-- 都没有 —— 扫描确认 0 条，也就是说从来没有日志能落上去。本批两条规则
-- 就是把这对码接上，不是新建码。
--
-- 方向靠 body_match 分，两侧抽同一个 Nbr IP -> 同指纹 -> clear 关得掉 raise：
--   'to DOWN'  -> OSPF_DOWN   from FULL to DOWN, Neighbor Down: Dead timer expired
--   'to FULL'  -> OSPF_UP     from LOADING to FULL, Loading Done
-- 大小写照抄现网正文（状态名全大写），body_match 是大小写敏感的子串判断。
--
-- object_regex 抽 Nbr 后面的 router-id/邻居IP，和 BGP_DOWN/BFD_DOWN 一样是
-- peer 型对象。不抽正文里的接口名：一个接口上可以有多个邻居，抽接口会把
-- 两个邻居的 down 并成一行。
--
-- 中间态（to INIT / to EXCHANGE / to LOADING / to 2WAY）本批不配规则：
-- Cisco 默认的 log-adjacency-changes（不带 detail）只打 to FULL 和 to DOWN
-- 两种，中间态压根不发。真有设备配了 detail，中间态会落 UNKNOWN_MNEMONIC
-- 缺口清单，到时按实际条数再决定加码还是拉黑 —— 现在先配就是凭空多一个
-- 永远不命中的码。注意兜底行也不能配：不带 body_match 的兜底会把中间态
-- 全吞进某一个方向，比落缺口清单更糟。
--
-- 'from 2WAY to DOWN'（邻居彻底消失）和 'Adjacency forced to reset'（手动
-- clear ip ospf process）都归 OSPF_DOWN：从子串没法可靠区分运维操作和真
-- 故障，归 raise 侧可接受，恢复的 to FULL 会跟上来关掉。
--
-- vendor 用 '*' 不收窄到 cisco_ios：这个拼写本身已经锁死平台 ——
-- NX-OS 拼 OSPF-5-ADJCHANGE、IOS-XR 拼 ROUTING-OSPF-5-ADJCHG
-- （log_config.txt 第 730/738 行），剥出来都是另一个 mnemonic，
-- 落不到这两行，不存在误命中。而发这条的设备在 devices.vendor 里登记成
-- cisco_ios 还是 cisco_xr 未确认，写死一个万一对不上就是哑火
('*', 'OSPF-5-ADJCHG', 'exact', '', 'to DOWN',
 'OSPF_DOWN', 'Nbr\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'Process 1, Nbr 172.21.0.10 on GigabitEthernet0/0 from FULL to DOWN, Neighbor Down: Dead timer expired'),
('*', 'OSPF-5-ADJCHG', 'exact', '', 'to FULL',
 'OSPF_UP', 'Nbr\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'Process 1, Nbr 172.21.0.10 on GigabitEthernet0/0 from LOADING to FULL, Loading Done，按OSPF_DOWN的指纹回关'),
-- 设备拒绝给邻居下发 MD5 口令（cisco_nx，现网8条刷在同一个peer上）。
-- 正文：Cannot set MD5 password for peer 172.28.1.162
-- object 抽 peer IP，和 BGP_DOWN/UP 用同一个表达式，同一场故障里能对齐。
-- 本行没有恢复写法，且 event 是 stateless —— 配成 raise 会永远关不掉
('cisco_nx', 'BGP-3-MD5PASS', 'exact', '', '',
 'BGP_MD5_SET_FAILED', 'peer\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'Cannot set MD5 password for peer 172.28.1.162'),
-- 源MAC和本地VRRP/HSRP虚拟IP冲突。object_regex留空：按用户要求不拆
-- VLAN/port-channel，一台设备一次冲突算一条
('cisco_nx', 'ARP-3-DUP_VADDR_SRC_IP', 'exact', '', '',
 'ARP_VADDR_CONFLICT', '', 100,
 'Source address of packet received from 0000.0c9f.f5df on Vlan1503(port-channel4000) is duplicate of local virtual ip, 10.37.32.1'),
-- 同一个冲突检测的另一种写法：抓到的源MAC占用的是本机实体 IP 而非虚拟 IP
-- （正文尾巴是 'duplicate of local, 172.25.11.38'，没有 'virtual ip'）。
-- 归同一个码：同一套 ARP 检测机制、同一类故障（有人在用别人的 IP）；
-- object_regex 同样留空，与上面那条保持同一份指纹口径
('cisco_nx', 'ARP-2-DUP_SRC_IP', 'exact', '', '',
 'ARP_VADDR_CONFLICT', '', 100,
 'arp [4943]  Source address of packet received from d6f7.68e8.6b21 on Vlan1011(port-channel1000) is duplicate of local, 172.25.11.38'),
-- ===== BFD：状态对 + SESSION_REMOVED 并入 raise 侧，CREATED/MOVED 拉黑 =====
--
-- 改之前：
--   STATE_DOWN                        -> BGP_DOWN（借BGP的指纹）
--   STATE_UP / CREATED / REMOVED / MOVED -> BFD_SESSION_CHG（过程记录码）
-- 现在：
--   STATE_DOWN -> BFD_DOWN（raise）    STATE_UP -> BFD_UP（clear）
--   REMOVED    -> BFD_DOWN（raise）    见下面那条规则
--   CREATED / MOVED                    -> syslog_black_list，L2 拦掉
--   BFD_SESSION_CHG 事件码删除
--
-- 推翻的三个原决定（用户已确认）：
--   1. "BFD 掉了就是 BGP 掉了，归同一个码只出一条告警" —— 现在 BFD 有自己
--      的一对 raise/clear，不再挖 BGP 的指纹。代价：一次 BGP 链路故障会同时
--      出 BFD_DOWN 和 BGP_DOWN 两条告警（原来合成一条）。换来的是 BFD 能
--      自动回关 —— 原来 STATE_DOWN 开的那行 BGP_DOWN 只能等 BGP-5-ADJCHANGE
--      的 Up，BFD 自己恢复了也关不掉。
--   2. "四条连起来能还原一次邻居震荡的全过程，所以不拉黑" —— 见
--      syslog_black_list 里 BFD 那两条。
--   3. "SESSION_REMOVED 是 down 之后的必然结果，不是独立故障，直接拉黑" ——
--      2026-12-09 dc07/dc05 链路口子上的实例推翻了这条。时间线：
--        10:30:07 STATE_DOWN(Echo Function Failed) -> BFD_DOWN open
--        10:30:08 STATE_UP                          -> BFD_UP 把它 clear 掉
--        10:30:11 ETHPORT IF_DOWN_LINK_FAILURE      -> 端口真断
--        10:30:14 SESSION_REMOVED                   -> 原来被 L2 丢掉
--      端口先死的时候 BFD 来不及再发 STATE_DOWN，REMOVED 就是这一层唯一的
--      "会话已经不在了"的表达。被拦掉之后，告警停在"1 秒前就恢复了"的假
--      clear 上，看板显示 BFD 正常而链路是断的；而 172.28.2.130 那种没等到
--      STATE_UP 的，BFD_DOWN 则一直 open 没有收尾信号。两个方向都缺同一类
--      信息，所以并进 raise 侧，不新建码：
--        同段内先 Down->Up->Removed，L7 判 ACTION_REOPEN，把这行翻回 open
--
-- 三条正文抽出的都是 neighbor IP（实测 'BFD session 1090519096 to neighbor
-- 172.28.2.14 on interface Vlan101 has gone down. Reason: Path Down.'、
-- '... is up.'、'BFD session to neighbor 172.28.2.130 on interface Eth1/7 has
-- been removed' 都抽出 peer IP）-> 与 STATE_DOWN 同指纹 -> 能收回同一行。
-- 正文里的 session ID（1090519096）每次不同，不能拿来当对象。
--
-- 代价（明确记下）：删 BFD 配置、改 neighbor 这类人工操作也会打 REMOVED，
-- 现在会开一条 BFD_DOWN。真删了配置就不会有 STATE_UP 来关它，需要人工确认。
-- 如果哪天这类操作在当前现网里量变多，再考虑加 ignored 的时间窗（不能退回
-- 拉黑 —— 那就又回到本次这个盲区）。
--
-- 线上库是把前两行的 event_code 从 BGP_DOWN / BFD_SESSION_CHG 改成
-- BFD_DOWN / BFD_UP（UPDATE，不是插新行：event_code 不在 uniq_match 里）。
('*', 'BFD-5-SESSION_STATE_DOWN', 'exact', '', '',
 'BFD_DOWN', 'neighbor\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'BFD session 1090519096 to neighbor 172.28.2.14 on interface Vlan101 has gone down. Reason: Path Down.'),
('*', 'BFD-5-SESSION_STATE_UP', 'exact', '', '',
 'BFD_UP', 'neighbor\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'BFD session 1090519100 to neighbor 172.28.2.14 on interface Vlan101 is up.，按BFD_DOWN的指纹回关'),
('*', 'BFD-5-SESSION_REMOVED', 'exact', '', '',
 'BFD_DOWN', 'neighbor\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'BFD session to neighbor 172.28.2.130 on interface Eth1/7 has been removed。会话消失本身就是down：端口先死时STATE_DOWN不会再来，这条是唯一的信号'),
-- SESSION_CREATED / SESSION_MOVED 两条规则已删除，对应 mnemonic 进了
-- syslog_black_list。CREATE 是配置下发/邻居起来的伴生记录，MOVED 正文
-- 只有 session ID 和板卡号；REMOVED 已按上面第 3 条改成 raise 规则。
('*', 'ETHPORT-5-SPEED', 'exact', '', '',
 'IF_ATTR_CHG', 'Interface\\s+([^\\s,(]+)', 100,
 '协商速率变化，端口up的伴生日志'),
('*', 'ETHPORT-5-IF_DUPLEX', 'exact', '', '',
 'IF_ATTR_CHG', 'Interface\\s+([^\\s,(]+)', 100,
 '双工模式变化，伴生日志'),
('*', 'ETHPORT-5-IF_RX_FLOW_CONTROL', 'exact', '', '',
 'IF_ATTR_CHG', 'Interface\\s+([^\\s,(]+)', 100,
 '收向流控变化，伴生日志'),
('*', 'ETHPORT-5-IF_TX_FLOW_CONTROL', 'exact', '', '',
 'IF_ATTR_CHG', 'Interface\\s+([^\\s,(]+)', 100,
 '发向流控变化，伴生日志'),
-- FortiGate：mnemonic 取 logid
-- 原来这里还有一条 ('fortinet','0100032003') -> LOGIN_FAIL，2026-12-01 已删除：
-- 用户要求不看登录失败，logid 进了 syslog_black_list，规则成了死码，直接删掉
-- 不留"开关"。要恢复识别得重新加规则，正文样例见黑名单那条的 descr
('fortinet', '0101037129', 'exact', '', '',
 'BGP_DOWN', 'remote_ip=(\\d+\\.\\d+\\.\\d+\\.\\d+)', 100,
 'IPSec 隧道 down 当邻居 down 处理'),
-- mnemonic 留空：只对剥不出 mnemonic 的报文生效，走模糊匹配
-- 原来这里还有一条 contains 'authentication failure' -> LOGIN_FAIL，
-- 2026-12-01 已删除，同上（该短语已进 syslog_black_list 的 scope=message）
('*', '', 'regex', '[Cc]onfigured from (console|vty)', '',
 'CONFIG_CHG', '', 300,
 'Configured from vty by admin，无mnemonic'),
-- MAC 漂移：L2FM-4-L2FM_MAC_MOVE2 的正文带版本号 2，不同型号/版本可能
-- 是 L2FM_MAC_MOVE（不带 2），mnemonic 不一样要分别配一行，不能只认一种
('cisco_nx', 'L2FM-4-L2FM_MAC_MOVE2', 'exact', '', '',
 'MAC_FLAP', 'Mac\\s+([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})', 100,
 'Mac e67b.0b15.973f in vlan 1080 has moved from Po43 to Po45'),
-- IOS / IOS-XE 的 MAC 漂移写法，和上面 NX-OS 那条是同一事件的另一套 mnemonic。
-- 正文结构不同，正则不能共用：
--   NX-OS  'Mac e67b.0b15.973f in vlan 1080 has moved from Po43 to Po45'
--   IOS    'Host b64e.d188.8b37 in vlan 148 is flapping between port Po1 and port Gi1/0/18'
-- 一个是 Mac 开头、一个是 Host 开头，MAC 格式都是点分四位。
-- 用 'Host\s+' 锚定，不用裸的 MAC 正则 —— 裸正则会在正文里碰到别的
-- 十六进制串时抓错（这条正文后半截有 Po1 / Gi1/0/18，现在不含点分四位的
-- 串，但别的型号的正文不保证）。
--
-- vendor 用 '*' 不收窄到 cisco_ios：SW_MATM 在 IOS / IOS-XE / 部分
-- Catalyst 上都见过，而现网这条的源 IP 还没确认到具体设备。
-- 命中后看 stats 里按 vendor 的分布再决定要不要收窄
('*', 'SW_MATM-4-MACFLAP_NOTIF', 'exact', '', '',
 'MAC_FLAP', 'Host\\s+([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})', 100,
 'Host b64e.d188.8b37 in vlan 148 is flapping between port Po1 and port Gi1/0/18'),
-- 华为 V200R022 口 down/up 的另一套 mnemonic：DEVM 是物理层、IFNET 是接口协议层，
-- 同一次物理翻动两条一起打，对象字段名不同（EntPhysicalName vs ifName），分别配正则
('huawei', 'DEVM/2/hwPortDown', 'exact', '', '',
 'IF_DOWN', 'EntPhysicalName=([^,)]+)', 100,
 'EntPhysicalIndex=16847137, EntPhysicalName=GE1/0/32, hwPortDownReason=0, ifOperStatus=0, ifAdminStatus=1, faultID=144384'),
('huawei', 'DEVM/4/hwPortUp', 'exact', '', '',
 'IF_UP', 'EntPhysicalName=([^,)]+)', 100,
 'EntPhysicalIndex=16847137, EntPhysicalName=GE1/0/32, ifOperStatus=1, ifAdminStatus=1'),
('huawei', 'IFNET/2/linkDown_active', 'exact', '', '',
 'IF_DOWN', 'ifName=([^,)]+)', 100,
 'ifName=GE1/0/32, AdminStatus=UP, OperStatus=DOWN, Reason=Interface physical link is down, mainIfname=GE1/0/32'),
('huawei', 'IFNET/2/linkDown_clear', 'exact', '', '',
 'IF_UP', 'ifName=([^,)]+)', 100,
 'ifName=GE1/0/32, AdminStatus=UP, OperStatus=UP, Reason=Interface physical link is up, mainIfname=GE1/0/32'),
-- 华为 VLAN 环路导致的 MAC 漂移 trap，MAC 地址是四段中划线格式（c6e5-964a-24b5），
-- 和 cisco_nx 的点分格式不一样，正则单独配
('huawei', 'FEI/4/hwMflpVlanLoopPeriodicTrap', 'exact', '', '',
 'MAC_FLAP', 'address\\s*:\\s*([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})', 100,
 'MAC flapping detected, VlanId = 136, Original-Port = Eth-Trunk100, Flapping port 1 = Eth-Trunk1, port 2 = -. ...address : c6e5-964a-24b5'),
-- 华为MAC漂移的第三种mnemonic写法(FWM-ETH/4/，Comware/分隔式，FAC段
-- 带中划线)。l1_prepare.py的MNEMONIC_REGS已把中划线收进FAC段字符类，
-- 现在能正常剥出完整mnemonic，不用再走fuzzy。和FEI/4/
-- hwMflpVlanLoopPeriodicTrap同族，对象提取正则直接沿用
('huawei', 'FWM-ETH/4/hwMflpVlanLoopAlarm_active', 'exact', '', '',
 'MAC_FLAP', 'address\\s*:\\s*([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})', 100,
 '%%01FWM-ETH/4/hwMflpVlanLoopAlarm_active(l):CID=0x0-alarmID=0x095e0012;MAC flapping detected, VlanId = 128, Original-Port = Eth-Trunk1, Flapping port 1 = Eth-Trunk100, port 2 = -. Check the network connected to the interface learning a flapping MAC address : 92d6-2d33-1343.'),
-- 上面_active(触发)的恢复对端，归MAC_FLAP_RECOVER（和UCSUPPRESSRESUME
-- 同理：stateless靠窗口静默自动恢复，这条只用于回溯环路何时消失）
('huawei', 'FWM-ETH/4/hwMflpVlanLoopAlarm_clear', 'exact', '', '',
 'MAC_FLAP_RECOVER', '', 100,
 '%%01FWM-ETH/4/hwMflpVlanLoopAlarm_clear(l):CID=0x0-alarmID=0x095e0012-clearType=service_resume;Mac flapping detection recovered in vlan 136.'),
-- Cisco NX-OS 的MAC漂移限速保护，和华为SECE/4/UCSUPPRESS同族（都是
-- "漂移触发限速/禁学习"），但这条正文没有接口也没有MAC，只有VLAN号，
-- 对象只能用VLAN号——MAC_FLAP下又多一种对象语义（MAC/接口/VLAN三种
-- 都有了），这是继续沿用SECE/4/UCSUPPRESS时就接受的权衡
('cisco_nx', 'L2FM-2-L2FM_MAC_FLAP_DISABLE_LEARN', 'exact', '', '',
 'MAC_FLAP', '(vlan\\s+\\d+)', 100,
 'Disabling learning in vlan 1000 for 120s due to too many mac moves'),
-- 上面禁学习的恢复，归MAC_FLAP_RECOVER，和UCSUPPRESSRESUME/
-- hwMflpVlanLoopAlarm_clear同理：stateless靠窗口静默自动恢复
('cisco_nx', 'L2FM-2-L2FM_MAC_FLAP_RE_ENABLE_LEARN', 'exact', '', '',
 'MAC_FLAP_RECOVER', '', 100,
 'Re-enabling learning in vlan 1000'),
-- H3C 风扇故障。mnemonic 只能填 DEV/1/FAN ——
-- l1_prepare.strip_mnemonic 的正则在斜杠最后一段碰到空格就截断，
-- "DEV/1/FAN STATE CHANGES TO FAILURE" 实际剥出来的是 "DEV/1/FAN"，
-- 要靠 body_match 认后面的 STATE CHANGES TO FAILURE 才能区分故障/恢复。
--
-- 恢复侧（NORMAL / RECOVERED）本次改动已补上，就在下面 —— 这是原来
-- 注释里"等现网出现 FAN STATE CHANGES TO NORMAL 之类的回显再补"等的
-- 那批样例，2026-11-30 从 10.39.240.39 的缺口清单里拿到
('h3c', 'DEV/1/FAN', 'exact', '', 'STATE CHANGES TO FAILURE',
 'PSU_FAIL', 'fan ID is\\s+(\\d+)', 100,
 '%%10DEV/1/FAN STATE CHANGES TO FAILURE(t):-DevIP=10.39.240.32; Trap ...<hh3cfanfailure>: fan ID is 1'),
-- 上面那条的恢复对端，归 PSU_OK。object_regex 和故障侧**一字不差**
-- （都抽 fan ID 后面的数字）-> 同指纹 -> L6 按 raise_code 换算后落到
-- PSU_FAIL 那一段上，把 open 翻成 clear。
-- 这是 H3C 风扇告警的第一条可用回关路径：在此之前 DEV/1/FAN、
-- DEV/4/FAN 开出来的 PSU_FAIL 只能等 cisco 那条 NOHMS_PS_RECOVERED，
-- 而那条在华三设备上永远不会出现，等于永久 open
('h3c', 'DEV/1/FAN', 'exact', '', 'STATE CHANGES TO NORMAL',
 'PSU_OK', 'fan ID is\\s+(\\d+)', 100,
 '%%10DEV/1/FAN STATE CHANGES TO NORMAL(t):-DevIP=10.39.240.39; Trap ...<hh3cFanNormal>: fan ID is 1，按PSU_FAIL的指纹回关'),
-- H3C 风扇故障的第二套 mnemonic：DEV/1/FAN 是 trap、DEV/4/FAN 是日志，
-- 同一次故障两条一起打。抽出的 fan ID 相同 -> 同一指纹 -> 只出一条告警。
-- mnemonic 同样只能填到 DEV/4/FAN（空格截断），靠 body_match 认 FAILED
('h3c', 'DEV/4/FAN', 'exact', '', 'FAN FAILED',
 'PSU_FAIL', 'Fan\\s+(\\d+)\\s+failed', 100,
 '%%10DEV/4/FAN FAILED(l):-DevIP=10.39.240.33;   Fan 1 failed.'),
-- DEV/4/FAN 的恢复对端。body_match 用 'FAN RECOVERED'（和故障侧的
-- 'FAN FAILED' 互斥，实测两条正文不会交叉命中）。
-- object_regex 是 'Fan\\s+(\\d+)\\s+recovered' 而不是直接抄故障侧的
-- '...failed'：正文的动词变了，抄过来抽不出对象。抽出的数字和故障侧
-- 一致（都是风扇编号）-> 同指纹 -> 关得掉
('h3c', 'DEV/4/FAN', 'exact', '', 'FAN RECOVERED',
 'PSU_OK', 'Fan\\s+(\\d+)\\s+recovered', 100,
 '%%10DEV/4/FAN RECOVERED(l):-DevIP=10.39.240.39; Fan 1 recovered.，按PSU_FAIL的指纹回关'),
-- H3C 电源故障，并入PSU_FAIL（不单独定级，维持event_code原有的P2）
('h3c', 'DEV/2/POWER_FAILED', 'exact', '', '',
 'PSU_FAIL', 'Power\\s+(\\d+)\\s+failed', 100,
 '%%10DEV/2/POWER_FAILED: -DevIP=172.31.1.40; Power 2 failed.'),
-- cisco_nx 电源故障/缺失，并入PSU_FAIL。两条正文开头都是
-- "Power supply N"，共用同一个提取正则
('cisco_nx', 'PLATFORM-2-PS_FAIL', 'exact', '', '',
 'PSU_FAIL', 'Power supply\\s+(\\d+)', 100,
 'Power supply 2 failed or shut down (Serial number LIT25242LUS)'),
('cisco_nx', 'PLATFORM-2-PS_ABSENT', 'exact', '', '',
 'PSU_FAIL', 'Power supply\\s+(\\d+)', 100,
 'Power supply 2 is absent/shutdown, ps-redundancy might be affected'),
-- 电源在位但没输出（"detected but shutdown"）。语义等同 PS_ABSENT ——
-- 这一路电源不供电了，冗余已经降级，所以并入 PSU_FAIL 不单独成码。
-- 正文格式和 PS_ABSENT 完全一致，object_regex 照抄 -> 同指纹 ->
-- 同一个电源的 PS_FAIL / PS_ABSENT / PS_DETECT / PFMA / NOHMS 五条
-- 收敛成一行告警，NOHMS_PS_RECOVERED 一条就能关掉
('cisco_nx', 'PLATFORM-2-PS_DETECT', 'exact', '', '',
 'PSU_FAIL', '[Pp]ower supply\\s+(\\d+)', 100,
 'Power supply 2 detected but shutdown (Serial number DCA201640MD)，在位但不供电，语义同PS_ABSENT'),
-- 电源容量变化。并入 PSU_FAIL 的理由：正文自己说了 "possibly due to
-- On/Off or power cable removal/insertion" —— 容量变了就是这一路电源
-- 被插拔/开关过，和上面那几条是同一件事的不同子系统视角。
--
-- object_regex 必须单独写：这条的正文是 'Power supply PS2'（带 PS 前缀），
-- 上面那几条是 'Power supply 2'。直接抄 '[Pp]ower supply\\s+(\\d+)'
-- 在这条上抽不出对象（PS2 的 P 不是数字），对象为空就和故障侧不同指纹，
-- 拔一次电源会多出一行告警。写成 PS(\\d+) 抽出纯数字 '2'，和其余四条
-- 对齐（这正是 SKILL.md 说的"不能照抄正则，要对着正文实测"）
('cisco_nx', 'PLATFORM-2-PS_CAPACITY_CHANGE', 'exact', '', '',
 'PSU_FAIL', '[Pp]ower supply\\s+PS(\\d+)', 100,
 'Power supply PS2 changed its capacity. possibly due to On/Off or power cable removal/insertion (Serial number DCA201640MD)。正文带PS前缀，正则单独写才能和PS_FAIL同指纹'),
-- 同一次电源故障在 cisco_nx 上还会由另外两个子系统各打一条，FACILITY
-- 段和 PLATFORM 完全不同（PFMA = 平台管理，NOHMS = 硬件健康监控），
-- 剥出来是三个不同的 mnemonic，dict 查不到彼此，必须各配一套：
--   PLATFORM-2-PS_FAIL                   （上面那条）
--   PFMA-2-PS_FAIL                       'Power supply 2 failed or shutdown (Serial number ...)'
--   NOHMS-2-NOHMS_DIAG_ERR_PS_FAIL       'System minor alarm on power supply 2: failed or not powered up'
-- 三条归同一个 PSU_FAIL、抽同一个电源编号 -> 同指纹 -> 一次故障只出
-- 一条告警（和 IF_DOWN 收敛多条端口日志是同一个套路）。
--
-- object_regex 的 P 要写成 [Pp]：PLATFORM/PFMA 的正文是大写
-- 'Power supply N'，而 NOHMS 的是小写 'power supply N'，原来那条
-- 大写开头的正则在 NOHMS 上抽不出对象
('cisco_nx', 'PFMA-2-PS_FAIL', 'exact', '', '',
 'PSU_FAIL', '[Pp]ower supply\\s+(\\d+)', 100,
 '%PFMA-2-PS_FAIL: Power supply 2 failed or shutdown (Serial number LIT20472LF7)'),
('cisco_nx', 'NOHMS-2-NOHMS_DIAG_ERR_PS_FAIL', 'exact', '', '',
 'PSU_FAIL', '[Pp]ower supply\\s+(\\d+)', 100,
 '%NOHMS-2-NOHMS_DIAG_ERR_PS_FAIL: System minor alarm on power supply 2: failed or not powered up'),
-- ===== 这是第一条 PSU_OK 恢复规则 =====
-- 之前扫描发现 PSU_FAIL 的 clear_code=PSU_OK 在 syslog_rule 里一条规则
-- 都没有，意味着电源告警开出来就永久 open 关不掉（l7 的 sweep() 不关
-- raise 类）。现网终于拿到恢复日志样例（NOHMS 的 _PS_RECOVERED），
-- 配上这条之后电源告警才真正能自动恢复。
--
-- 对象提取和上面故障侧完全一致（都抽电源编号 2）-> 同指纹 ->
-- L6 按 raise_code 换算后落到 PSU_FAIL 那一段上，把 open 翻成 clear
('cisco_nx', 'NOHMS-2-NOHMS_DIAG_ERR_PS_RECOVERED', 'exact', '', '',
 'PSU_OK', '[Pp]ower supply\\s+(\\d+)', 100,
 '%NOHMS-2-NOHMS_DIAG_ERR_PS_RECOVERED: Recovered: System minor alarm on power supply 2: failed or not powered up'),
-- PLATFORM 的恢复侧。这两条原先在 L2 黑名单里（按 csw1_corp_cq_m19 的
-- 开机自检留痕整族拉黑），但 cisco_nx 上它们同样是电源拔插恢复时的正常
-- 播报：oob_mdu64_prod_dc07_m01 2026-12-02 22:47 掉电、23:02 恢复，恢复
-- 批次只有 PS_FOUND/PS_OK/PS_STATUS/PS_FANOK/CAPACITY_CHANGE，没有
-- NOHMS_PS_RECOVERED。拉黑导致 PSU_FAIL 只能等 NOHMS 来关，这类设备
-- 告警开出去关不掉。从黑名单移出，按电源编号抽对象，和故障侧同指纹。
('cisco_nx', 'PLATFORM-2-PS_OK', 'exact', '', '',
 'PSU_OK', '[Pp]ower supply\\s+(\\d+)', 100,
 'Power supply 2 ok (Serial number DCA201640MD)，按PSU_FAIL同指纹回关'),
-- 恢复批次里的伴随播报，正文是 'Fan in Power supply 2 ok'，同一个正则
-- 抽出电源编号 2，和 PS_OK 落同一指纹
('cisco_nx', 'PLATFORM-2-PS_FANOK', 'exact', '', '',
 'PSU_OK', '[Pp]ower supply\\s+(\\d+)', 100,
 'Fan in Power supply 2 ok，电源恢复时的伴随播报，按PSU_FAIL同指纹回关'),
-- 硬件状态播报（FAN/PS/MODULE/SUP）。这一族原先按 csw1_corp_cq_m19 的
-- 开机自检留痕整族拉黑，但 PS_STATUS 带真实状态（PS_OK/PS_SHUT，
-- 10.39.240.117 在 11-28 一天内多次翻转），FAN/MOD/SUP 同理是模块级状态。
-- 事件码统一走 PSU_FAIL/PSU_OK（语义就是电源/风扇/板卡故障）：
--   PS/FAN 抽编号，和故障侧同指纹；板卡/主控抽不出稳定对象，按整机
--   （object='-'）记录。
-- 同一 mnemonic 两条规则：OK 侧 priority 100 先判，非 OK 的兜底走故障侧
('cisco_nx', 'PLATFORM-5-PS_STATUS', 'exact', '', 'PS_OK',
 'PSU_OK', '[Pp]owerSupply\\s+(\\d+)', 100,
 'PowerSupply 2 current-status is PS_OK，电源恢复侧'),
('cisco_nx', 'PLATFORM-5-PS_STATUS', 'exact', '', '',
 'PSU_FAIL', '[Pp]owerSupply\\s+(\\d+)', 200,
 'PowerSupply 2 current-status is PS_SHUT（现网唯一非OK样例），电源异常侧'),
('cisco_nx', 'PLATFORM-5-FAN_STATUS', 'exact', '', 'FAN_OK',
 'PSU_OK', 'Fan module\\s+(\\d+)', 100,
 'Fan module 4 (Serial number ) Fan4(sys_fan4) current-status is FAN_OK，风扇恢复侧'),
('cisco_nx', 'PLATFORM-5-FAN_STATUS', 'exact', '', '',
 'PSU_FAIL', 'Fan module\\s+(\\d+)', 200,
 '风扇非 FAN_OK 的状态播报按故障处理（现网只有 FAN_OK 样例）'),
('cisco_nx', 'PLATFORM-2-FANMOD_FAN_OK', 'exact', '', '',
 'PSU_OK', 'Fan module\\s+(\\d+)', 100,
 'Fan module 4 (Fan4(sys_fan4) fan) ok，风扇恢复侧'),
('cisco_nx', 'PLATFORM-5-MOD_STATUS', 'exact', '', 'MOD_STATUS_ONLINE',
 'PSU_OK', '', 100,
 'SUP sub Module 1 current-status is MOD_STATUS_ONLINE/OK，板卡上线，整机级记录'),
('cisco_nx', 'PLATFORM-5-MOD_STATUS', 'exact', '', '',
 'PSU_FAIL', '', 200,
 '板卡非 ONLINE/OK 状态按整机问题记录（现网只有 ONLINE 样例）'),
('cisco_nx', 'MODULE-5-ACTIVE_SUP_OK', 'exact', '', '',
 'PSU_OK', '', 100,
 'Supervisor 1 is active (Serial number: FDO25431XHN)，主控上线/切换，整机级记录'),
-- 思科风扇低转速。单独事件码不并进 PSU_FAIL：没有恢复日志，
-- 并进去会让 PSU_FAIL->PSU_OK 的配对关不掉它
('cisco_ios', 'ENVMON-4-ONE_FAN_LOW_RPM', 'exact', '', '',
 'FAN_LOW_RPM', 'Fan\\s+(\\d+)', 100,
 'Warning: Fan 4 is running at low RPM. Rotation speed is now high for all other fans.'),
-- 华为 PoE 的 PD 插拔：syslog 与 trap 各打一条，归同一事件码、抽同一对象，
-- 落同一指纹，一次插拔只出一条记录（同 DEVM/IFNET 那一对）。
-- object_regex 用 Interface=([^,)]+) 同时吃下两种正文，不能写 ([^)]+) ——
-- 后者会把 "48, Interface=GE1/0/48" 整段抓进来
('huawei', 'POE/6/PDCONNECT', 'exact', '', '',
 'POE_PD_CHG', 'Interface=([^,)]+)', 100,
 'PD on the interface is connected. (Interface=GE1/0/48)'),
('huawei', 'POE/6/PDDISCONNECT', 'exact', '', '',
 'POE_PD_CHG', 'Interface=([^,)]+)', 100,
 'PD on the interface is disconnected. (Interface=GE1/0/48)'),
('huawei', 'POE/4/hwPoePdConnected_active', 'exact', '', '',
 'POE_PD_CHG', 'Interface=([^,)]+)', 100,
 'PD connected. (IfIndex=48, Interface=GE1/0/48)，PDCONNECT的伴生trap'),
('huawei', 'POE/4/hwPoePdDisconnected_active', 'exact', '', '',
 'POE_PD_CHG', 'Interface=([^,)]+)', 100,
 'PD disconnected. (IfIndex=47, Interface=GE1/0/47)，PDDISCONNECT的伴生trap'),
-- 华为 MAC 漂移限速，已并入 MAC_FLAP（原MAC_FLAP_SUPPRESS已废弃）。
-- 对象填接口名而不是MAC：正文没有MAC地址，只有被限速的接口。这会让
-- MAC_FLAP下同时存在"对象=MAC"和"对象=接口"两种指纹，是故意的权衡——
-- 保留对象类型不一致的代价，换回"一次漂移只有一个事件码"
('huawei', 'SECE/4/UCSUPPRESS', 'exact', '', '',
 'MAC_FLAP', 'Interface=([^,)]+)', 100,
 'MAC address flapping started on port. The rate of unknown unicast packets was limited to 50% of the port bandwidth.(Interface=GigabitEthernet0/0/36)'),
-- 设备自身做 DHCP 客户端要不到地址，正文里的键名是 InterfaceName
('huawei', 'DHCP/5/WAITOFFER_TIMEOUT', 'exact', '', '',
 'DHCP_TIMEOUT', 'InterfaceName=([^,)]+)', 100,
 'The DHCP server did not respond within the specified period. (Client InterfaceName=Vlanif1, CurrentState=Init, ...)'),
('huawei', 'PKI/4/LOCAL_EXPIRED', 'exact', '', '',
 'CERT_EXPIRED', '', 100,
 'LOCAL certificate (/OU=.../CN=S5720_device.pem) has expired for 71 days.'),
('h3c', 'SYSMIB/4/CLKCHANGE', 'exact', '', '',
 'CLOCK_CHG', '', 100,
 '<hh3cSysClockChangedNotification> System clock changed'),
-- DAEMON-3-SYSTEM_MSG 是大杂烩 mnemonic，各种守护进程都往里打。
-- body_match 把范围卡死在 NTP 丢包这一种正文 —— 不配的话这条会把所有
-- SYSTEM_MSG 都吞成 NTP_DROP，其余内容就从缺口清单里消失了
('cisco_nx', 'DAEMON-3-SYSTEM_MSG', 'exact', '', 'NTP Receive dropping message',
 'NTP_DROP', '', 100,
 'NTP Receive dropping message: Received NTP private mode packet from 35.210.65.179. Drop count: 44330'),
-- 加密许可带宽饱和。vendor 用 '*'：这条在 IOS / IOS-XE 上都见过，
-- 具体是哪台设备发的还没确认，先不限厂商，命中后看 stats 再收窄
('*', 'CERM-4-TX_BW_LIMIT', 'exact', '', '',
 'CRYPTO_BW', '', 100,
 'Maximum Tx Bandwidth limit of 85000 Kbps reached for Crypto functionality with securityk9 technology package license'),
-- 光模块电流/光功率越限。cisco_nx 两种严重度(3/4)都归 SFP_HEALTH，
-- 对象是本机接口——模块装在哪个口就盯哪个口
('cisco_nx', 'ETHPORT-4-IF_SFP_WARNING', 'exact', '', '',
 'SFP_HEALTH', 'Interface\\s+([^\\s,]+),', 100,
 'Interface Ethernet1/9, High Current Warning'),
('cisco_nx', 'ETHPORT-3-IF_SFP_ALARM', 'exact', '', '',
 'SFP_HEALTH', 'Interface\\s+([^\\s,]+),', 100,
 'Interface Ethernet1/9, High Rx Power Alarm'),
-- IF_XCVR_WARNING 是同一套 DDM 越限的另一种 mnemonic 写法（IF_SFP_* 的那对
-- 之外，NX-OS 还会用 XCVR 这个词），正文句式一致 'Interface Ethernet1/4,
-- High Rx Power Warning'，抽出的对象和上面两条同格式 -> 归同一个码
('cisco_nx', 'ETHPORT-4-IF_XCVR_WARNING', 'exact', '', '',
 'SFP_HEALTH', 'Interface\\s+([^\\s,]+),', 100,
 'Interface Ethernet1/4, High Rx Power Warning'),
-- 非认证/不支持的光模块，两条 mnemonic 归同一个 SFP_UNQUALIFIED。
-- 不并进 SFP_HEALTH：那个码是 DDM 读数越限（模块在劣化，该换），
-- 这个是型号不被设备认（资产/采购问题，不一定影响转发）。
--
-- object_regex 写 'interface\\s+...' 小写开头、不带尾部逗号 ——
-- 这两条正文是 "on interface Ethernet1/49 is not supported"，
-- 接口名在句中、后面跟空格，上面 SFP_HEALTH 那条 'Interface\\s+([^\\s,]+),'
-- 要求大写 I 且必须有逗号结尾，在这两条正文上抽不出来。
-- 字符类同时排掉逗号和左括号，和 IF_DOWN 那套对齐，这样同一个口的
-- SFP_UNQUALIFIED 和 IF_DOWN 抽出的名字格式一致（虽然是两个事件码、
-- 本来就不该同指纹，但排查时看板上两行的对象字段能对上）
('cisco_nx', 'ETHPORT-3-IF_UNSUPPORTED_TRANSCEIVER', 'exact', '', '',
 'SFP_UNQUALIFIED', 'interface\\s+([^\\s,(]+)', 100,
 'Transceiver on interface Ethernet1/49 is not supported，设备完全不支持这个型号'),
('cisco_nx', 'ETHPORT-4-IF_NON_QUALIFIED_TRANSCEIVER', 'exact', '', '',
 'SFP_UNQUALIFIED', 'interface\\s+([^\\s,(]+)', 100,
 'Non-qualified transceiver on interface Ethernet1/16 was detected，能用但没过兼容性认证。和UNSUPPORTED同码：都是型号问题，严重度差别交给人看'),
-- H3C Comware9 光模块 warning 档，OCCUR/CLEAR 成对。对象取 PhysicalName
-- 而不是 RelativeResource 里的 interface：同一个口两种写法
-- (FourHundredGigE1/0/57 vs 400GE1/0/57)，混用会出两个指纹。
-- CLEAR 侧有通道级写法(多带 channel:N)，PhysicalName 仍是口级，
-- 四个通道回关同一指纹，L7 判重走 ACTION_NONE，不会重复清
('h3c', 'OPTMOD/4/OPTICAL_WARNING_OCCUR', 'exact', '', '',
 'SFP_WARN', 'PhysicalName=([^\\s,)]+)', 100,
 'ErrorCode=600010 Reason=Transceiver voltage was too high:CurrentValue = 3.39 V, Threshold =3.53 V'),
('h3c', 'OPTMOD/4/OPTICAL_WARNING_CLEAR', 'exact', '', '',
 'SFP_WARN_CLEAR', 'PhysicalName=([^\\s,)]+)', 100,
 'ErrorCode=600010 Reason=Transceiver voltage decreased to the normal range，按SFP_WARN的指纹回关'),
-- ---------- 批量规则：mnemonic 非空、但 exact 表没接住时按 mnemonic 子串兜底 ----------
--
-- l3_parser._pick() 的判定顺序：exact 表先查，没命中才把下面这些
-- mnemonic='' 的 contains/regex 规则拿去对 mnemonic 串做匹配
-- （Rule.match_mnemonic，判的是 mnemonic 字段，不是正文）。
-- 剥不出 mnemonic 的报文仍然按正文匹配，和以前一样。
--
-- 为什么需要它：这两条的 FAC 段带槽位号和严重度
-- （'TAHUSD-SLOT1-4-...' / 'ACLQOS-SLOT1-4-...'），exact 就得每个槽位、
-- 每个严重度各配一条。批量规则一条接住所有变体。
--
-- 2026-11-30 之前这里配的是同样两条规则，但当时 _pick() 只在 mnemonic
-- 为空时才查 fuzzy 表；实测这两条 mnemonic 能完整剥出来（走
-- MNEMONIC_REGS 第 1 条，Cisco 两/三段式收中划线），所以从配上那天起
-- 就没生效过，日志一直落 UNKNOWN_MNEMONIC。当次修的是 _pick 的兜底
-- 逻辑，规则本身没动。
--
-- 缓存池超 90%。pattern 用 BUFFER_THRESHOLD_EXCEEDED 不用 'TAHUSD'：
-- 后者会把该 FAC 段下所有消息吞掉，那些还没见过，留着进缺口清单。
-- 现网这条大部分已被 L2 黑名单（scope=message, BUFFER_THRESHOLD_EXCEEDED）
-- 拦掉，规则留着当开关，见文件末尾"死码清单"
('cisco_nx', '', 'contains', 'BUFFER_THRESHOLD_EXCEEDED', '',
 'BUFFER_THRESHOLD', 'Module\\s+(\\d+)', 300,
 '%TAHUSD-SLOT1-4-BUFFER_THRESHOLD_EXCEEDED: Module 1 Instance 0 Pool-group buffer 90 percent threshold is exceeded!'),
-- TCAM 水线。object_regex 留空，不抽对象：正文里的 Inst/Tcam/Bank 是
-- 硬件位置，对排查没用 —— 要知道哪个区域满了得登设备看
-- show hardware access-list resource utilization。一台设备一条就够。
--
-- pattern 用 ACLQOS_OVER_THRESHOLD 不用 'ACLQOS'：后者会把这个模块的
-- 其它消息一起吞掉，那些还没见过，留着进缺口清单。
-- 现网样例（2026-11-30）：%ACLQOS-SLOT1-4-ACLQOS_OVER_THRESHOLD:
-- Inst 0 Tcam 2 Bank 0's (IPV4 RACL [racl]) usage has reached its threshold
('cisco_nx', '', 'contains', 'ACLQOS_OVER_THRESHOLD', '',
 'TCAM_THRESHOLD', '', 300,
 '%ACLQOS-SLOT1-4-ACLQOS_OVER_THRESHOLD: Inst 0 Tcam 2 Bank 0 (IPV4 RACL [racl]) usage has reached its threshold');

-- ============================================================
-- 种子数据：TACACS认证失败 / VLAN挂起 / 设备重启 / 接口丢包（4条）
--
-- 都是全新事件码，object_regex按各自正文格式单独配
-- ============================================================
INSERT IGNORE INTO syslog_rule
    (vendor, mnemonic, match_type, pattern, body_match,
     event_code, object_regex, priority, descr)
VALUES
-- 正文不带服务器地址，object_regex留空，不抽对象
('cisco_nx', 'TACACS-3-TACACS_ERROR_MESSAGE', 'exact', '', '',
 'TACACS_FAIL', '', 100,
 'All servers failed to respond'),
('cisco_nx', 'ETHPORT-3-IF_ERROR_VLANS_SUSPENDED', 'exact', '', '',
 'VLAN_SUSPENDED', 'Interface\\s+([^\\s,(]+)', 100,
 'VLANs 22 on Interface port-channel21 are being suspended. (Reason: Vlan is not allowed on Peer-link)'),
-- VLAN 挂起的恢复日志（"are removed from suspended state"）。并入
-- VLAN_SUSPENDED 同一个码，**不新开 VLAN_SUSPEND_CLEAR**（用户确认）。
--
-- 为什么不配成 clear 码：VLAN_SUSPENDED 是 stateless，靠窗口静默自动
-- 恢复。要让这条日志真去回关，得先把 VLAN_SUSPENDED 改成 raise，而
-- raise 类一旦恢复日志缺失（恢复发生在进程停机期间、或者挂起超过
-- window_sec 才恢复）就是一行永久 open 的假告警，l7 的 sweep() 不碰
-- raise 类。为一条日志换来这个风险不值。
--
-- 并入之后的实际效果：object_regex 和挂起侧一字不差（都抽
-- port-channel4000，已实测）-> 同指纹 -> 恢复这条落在挂起那一段里只是
-- counter +1，不多出一行告警。看板上仍是一行"VLAN挂起"，
-- 窗口静默后自动转恢复。想知道具体哪一刻恢复的，查 alarm_log 的原文
('cisco_nx', 'ETHPORT-3-IF_ERROR_VLANS_REMOVED', 'exact', '', '',
 'VLAN_SUSPENDED', 'Interface\\s+([^\\s,(]+)', 100,
 'VLANs 1,100,...,1130 on Interface port-channel4000 are removed from suspended state.。恢复日志并入同码：同指纹只累加counter，不新开VLAN_SUSPEND_CLEAR避免把stateless改成raise'),
-- 正文不带可抽取对象（设备自己就是对象），object_regex留空
('h3c', 'DEV/5/SYSTEM_REBOOT', 'exact', '', '',
 'DEVICE_REBOOT', '', 100,
 '%%10DEV/5/SYSTEM_REBOOT: -DevIP=172.31.1.40; System is rebooting now.'),
-- H3C 重启**完成**后的开机留痕，并入 DEVICE_REBOOT。和上面
-- DEV/5/SYSTEM_REBOOT 是一次重启的两端：那条是"收到指令，开始重启"
-- （重启前最后一条日志），这条是"起来了"（重启后第一条）。
-- 两条都不抽对象 -> 同指纹 -> 一次重启一行告警、counter=2。
--
-- 单独看这条的价值在于覆盖"没打 SYSTEM_REBOOT 就重启了"的情况：
-- 掉电/看门狗复位/硬件故障重启都不会有预告日志，只有这条开机留痕，
-- 而那恰恰是比计划内重启更要紧的场景。
--
-- 和已拉黑的 SYSLOG/6/SYSLOG_RESTART 的区别：那条只是 syslog 进程
-- 自己重启（设备没动），这条是整机重启
('h3c', 'IC/6/SYS_RESTART', 'exact', '', '',
 'DEVICE_REBOOT', '', 100,
 '%%10IC/6/SYS_RESTART: System restarted -- H3C Comware Software.。重启完成的开机留痕，和DEV/5/SYSTEM_REBOOT同指纹收敛；掉电/看门狗复位只有这条'),
-- 内核 soft lockup。KERN-0 是最高严重度档，和已拉黑的 KERN-2 / KERN-3
-- （那两档现网只见到风扇自动调速）是同一个大杂烩 mnemonic 的不同严重度，
-- 严重度数字不同就是不同 mnemonic，dict 查不到彼此，所以这档可以单独
-- 配规则而不受那两条黑名单影响。
--
-- 整个 KERN-0-SYSTEM_MSG 归 KERNEL_FAULT，不配 body_match。
-- KERN-0 是内核最高严重度档，现网出现的全是内核级故障（soft lockup、
-- Kernel panic - not syncing: softlockup、END: PANIC REPORT GENERATED），
-- 一次 panic 会连着打好几条，都该归同一个码。做了 body_match 反而要把
-- 每种拼法都列一遍（'soft lockup' 匹配不到连写的 'softlockup'，一漏就是
-- 规则哑火、日志照旧落缺口清单）。
-- 对比 KERN-2 / KERN-3：那两档已拉黑（现网只见风扇自动调速），严重度
-- 数字不同就是不同 mnemonic，dict 查不到彼此，互不影响。
--
-- object_regex 留空不抽 CPU 号：一次 lockup 常连带几个核一起报，
-- 抽 CPU#N 会把一次故障拆成几条告警。stateless + window 3600，同一台
-- 设备的一次内核故障收敛成一行，靠窗口静默自动恢复
('cisco_nx', 'KERN-0-SYSTEM_MSG', 'exact', '', '',
 'KERNEL_FAULT', '', 100,
 'KERN-0 内核级故障：soft lockup / Kernel panic - not syncing / PANIC REPORT GENERATED。整档归一个码，不按正文区分'),
-- 华为丢包阈值。ABNL(超阈值)/NL(恢复到阈值内)两条mnemonic分别对应，
-- 都归同一个stateless事件码，不配raise/clear对（见syslog_event注释）
('huawei', 'IFPDT/4/PKT_OUTDISCARD_ABNL', 'exact', '', '',
 'PKT_DISCARD', 'Interface=([^,)]+)', 100,
 'Interface output discard exceeded the log threshold. (Interface=GigabitEthernet0/0/32, Statistics=896, LogThreshold=300, LogInterval=...)'),
('huawei', 'IFPDT/4/PKT_OUTDISCARD_NL', 'exact', '', '',
 'PKT_DISCARD', 'Interface=([^,)]+)', 100,
 'Interface output discard restored to the log threshold. (Interface=GigabitEthernet0/0/32, Statistics=896, LogThreshold=300, LogInterval=...)'),
-- 华为CPU保护策略生效丢包，抽SlotId（正文没有接口信息）。和上面
-- PKT_DISCARD（转发面）不是同一事件码，见syslog_event注释
('huawei', 'SECE/6/QUEUE_DROP', 'exact', '', '',
 'CPU_QUEUE_DROP', 'SlotId=(\\d+)', 100,
 'Rate of packets to cpu exceeded the QUEUE limit. (SlotId=0, Queue0DropNumber=52, Queue1DropNumber=52, Queue2DropNumber=52, Queue3DropNumber=52,...)');

-- ============================================================
-- 种子数据：温度异常（三家厂商 15 条）
--
-- 来源：上一套系统的"温度异常"告警规则（sql/log_config.json，
-- 规则名"温度异常"、描述"需要IDC介入"、等级提示、设备组所有设备）。
-- 那边 15 条 keyword 全是 matchMode=3（包含），我们这边按 mnemonic
-- 全名进 dict，所以逐条照搬 mnemonic。
--
-- object_regex 全部留空：不抽对象，一台设备一条温度告警。
-- 同一块板多个传感器同时超限收敛成一条。
--
-- 归一到 TEMP_ALARM / TEMP_OK 一对：告警侧 10 条、恢复侧 5 条。
-- 不按 minor/major 拆，理由见 syslog_event 那一节的注释。
-- ============================================================
INSERT IGNORE INTO syslog_rule
    (vendor, mnemonic, match_type, pattern, body_match,
     event_code, object_regex, priority, descr)
VALUES
-- Cisco NX-OS。现网 rsw1_mdu15_prod_dc07_m01（N3K-C3048TP）在刷
-- MOD_TEMPMINALRM / MOD_TEMPOK 这一对，正文已核对：
--   Module-1 reported minor temperature alarm. Sensor=1 Temperature=46 MinThreshold=45
--   Module-1 recovered from minor temperature alarm. Sensor=1 Temperature=44 MinThreshold=45
-- 注意 MOD_TEMPMAJALRM 的严重度数字是 0 不是 2，照搬老系统的写法
('cisco_nx', 'PLATFORM-0-MOD_TEMPMAJALRM', 'exact', '', '',
 'TEMP_ALARM', '', 100, '思科温度告警（严重）'),
('cisco_nx', 'PLATFORM-2-MOD_TEMPMINALRM', 'exact', '', '',
 'TEMP_ALARM', '', 100,
 'Module-1 reported minor temperature alarm. Sensor=1 Temperature=46 MinThreshold=45'),
('cisco_nx', 'PLATFORM-2-MOD_TEMPMAJOR2WARM', 'exact', '', '',
 'TEMP_ALARM', '', 100, '思科温度告警，major 降到 warm'),
('cisco_nx', 'PLATFORM-2-MOD_TEMPMINOR2WARM', 'exact', '', '',
 'TEMP_ALARM', '', 100, '思科温度告警，minor 降到 warm'),
('cisco_nx', 'PLATFORM-2-MOD_TEMPOK', 'exact', '', '',
 'TEMP_OK', '', 100,
 'Module-1 recovered from minor temperature alarm. Sensor=1 Temperature=44 MinThreshold=45'),
('cisco_nx', 'PLATFORM-2-MOD_TEMPMAJOR_OK', 'exact', '', '',
 'TEMP_OK', '', 100, '思科温度告警恢复（major）'),
('cisco_nx', 'PLATFORM-2-MOD_TEMPWARM_OK', 'exact', '', '',
 'TEMP_OK', '', 100, '思科温度告警恢复（warm）'),
-- 华为
('huawei', 'ENTITYTRAP/1/ENTITYBRDTEMPALARM', 'exact', '', '',
 'TEMP_ALARM', '', 100, '华为温度异常'),
('huawei', 'BASETRAP/3/TEMRISING', 'exact', '', '',
 'TEMP_ALARM', '', 100, '华为单板温度高'),
('huawei', 'ENTITYTRAP/4/ENTITYBRDTEMPRESUME', 'exact', '', '',
 'TEMP_OK', '', 100, '华为温度恢复'),
-- 华三。恢复那条老系统给了完整写法 DEV/5/TEMPERATURE_NORMAL，照搬。
--
-- 告警那三条老系统只写了裸名（TEMPERATURE_ALARM / _SHUTDOWN / _WARNING），
-- 它那边是全文"包含"所以裸名能命中，我们按 mnemonic 全名查 dict 不行 ——
-- 实际日志里应该是 DEV/<数字>/TEMPERATURE_xxx，但严重度数字我没有现网
-- 样例核实，不照手册臆造（DEV/1/FAN 那次就是照手册写法配的，剥出来对不上，
-- 白配一轮）。
--
-- 所以这三条按 DEV/ 前缀 + 常见严重度数字各配一行，宁可多配几行废规则
-- 也不漏：数字不对的那几行永远不命中，不影响别的；对的那行会命中。
-- 拿到现网样例后把没命中的删掉即可（看 alarm_log 的 rule_id 分布）。
-- 数字取值依据 Comware 的惯例：1=alert 2=critical 3=error 4=warning
('h3c', 'DEV/1/TEMPERATURE_ALARM', 'exact', '', '',
 'TEMP_ALARM', '', 100, '华三温度告警。严重度数字待现网样例核实'),
('h3c', 'DEV/2/TEMPERATURE_SHUTDOWN', 'exact', '', '',
 'TEMP_ALARM', '', 100, '华三温度严重告警（会关板卡）。严重度数字待核实'),
('h3c', 'DEV/4/TEMPERATURE_WARNING', 'exact', '', '',
 'TEMP_ALARM', '', 100, '华三温度告警（预警）。严重度数字待现网样例核实'),
('h3c', 'DEV/5/TEMPERATURE_NORMAL', 'exact', '', '',
 'TEMP_OK', '', 100, '华三温度恢复'),
-- M-LAG keepalive。FAC 段带中划线，实测走 MNEMONIC_REGS[1] 能剥出
-- 'M-LAG/6/MLAG_KEEPALIVELINK_UP'，不用走 fuzzy。
-- object_regex 留空：正文没有任何可变字段。
--
-- !! DOWN 侧的 mnemonic 名没有现网样本，是按 UP 对称推的（Comware 的
--    UP/DOWN、OCCUR/CLEAR 都是这个构词法）。推错的话这条规则永不命中，
--    keepalive 断了不会告警，而 UP 那条会变成关不掉任何东西的 clear。
--    下次现网出现 keepalive down，照缺口清单里的实际 mnemonic 名修这一条
('h3c', 'M-LAG/6/MLAG_KEEPALIVELINK_DOWN', 'exact', '', '',
 'MLAG_KEEPALIVE_DOWN', '', 100,
 '按UP对称推的mnemonic名，无现网样本待核实。正文推测形如Keepalive link went down.'),
('h3c', 'M-LAG/6/MLAG_KEEPALIVELINK_UP', 'exact', '', '',
 'MLAG_KEEPALIVE_UP', '', 100,
 'Keepalive link came up.，按MLAG_KEEPALIVE_DOWN的指纹回关'),
-- cisco_nx 的 vPC peer-keepalive 收不到对端心跳。并入 MLAG_KEEPALIVE_DOWN：
-- vPC 和 H3C 的 M-LAG 是同一种双活技术的两家叫法，故障语义和后果完全
-- 一样（业务还靠 peer-link 转，但失去双主保护，peer-link 再断就裂脑），
-- 现成的 P2 定级直接套用。
--
-- object_regex 留空，不抽 domain 号：和 H3C 那条一样，keepalive 是每台
-- 设备一条，一台设备一条告警就够。抽 "domain 503" 不会出错但没意义 ——
-- 一台设备只有一个 vPC domain。
--
-- !! 恢复侧（cisco 的 PEER_KEEP_ALIVE_RECV_SUCCESS 之类）现网还没样本，
--    所以这条开出来的告警目前只能靠人工确认关掉。和 H3C 那边
--    MLAG_KEEPALIVELINK_DOWN 是"故障侧靠猜"刚好相反：这边故障侧有实样、
--    恢复侧没有。下次缺口清单里出现 VPC-2-PEER_KEEP_ALIVE_RECV 开头的
--    另一个 mnemonic，按实际名字补一条 MLAG_KEEPALIVE_UP（对象同样留空，
--    自然同指纹）
('cisco_nx', 'VPC-2-PEER_KEEP_ALIVE_RECV_FAIL', 'exact', '', '',
 'MLAG_KEEPALIVE_DOWN', '', 100,
 'In domain 503, VPC peer keep-alive receive has failed。vPC=思科侧的M-LAG，故障语义和后果一致，并入同码套用P2'),
-- SIC 模块温度控制电路异常。老系统归在同一条规则里，照搬
('h3c', 'HSC/4/SICTMPEXC', 'exact', '', '',
 'TEMP_ALARM', '', 100, 'SIC模块温度控制电路异常'),
-- 配置复制失败。vendor用'*'：样例是NX-OS的SYSMGR facility，但其它厂商
-- 配置落盘失败也可能走到不同mnemonic，这条先不限厂商，命中后再收窄。
-- object_regex留空：error-id是正文里变化的十六进制值，不是"对象"，
-- 不同error-id不该算成不同指纹——都是同一类"配置没写进flash"的故障
('*', 'SYSMGR-3-CFGWRITE_FAILED', 'exact', '', '',
 'CONFIG_WRITE_FAILED', '', 100,
 'Configuration copy failed (error-id 0x401E0004). error-id数值不同不消歧，都归同一事件'),
-- LACP聚合成员口individual状态，两条mnemonic都归IF_DOWN（成员口没能
-- 正常加入port-channel，异常状态）。body_match消歧两种正文——
-- PORT_INDIVIDUAL_DOWN是"is down"，PORT_INDIVIDUAL(无DOWN后缀)是
-- "is operationally individual"，但两者用的object_regex一致。
-- 注意：这两条mnemonic现网没有对应的IF_UP恢复写法（NX-OS的individual
-- 转回正常聚合时打的是另一个mnemonic，现网暂未见到），意味着这条
-- IF_DOWN告警可能需要人工确认接口状态后才能在看板上标记已处理，
-- 不会自动收到对应的IF_UP日志而回关
('cisco_nx', 'ETH_PORT_CHANNEL-5-PORT_INDIVIDUAL_DOWN', 'exact', '', 'is down',
 'IF_DOWN', 'port\\s+(\\S+?)\\s+is', 100,
 'individual port Ethernet1/19 is down'),
('cisco_nx', 'ETH_PORT_CHANNEL-4-PORT_INDIVIDUAL', 'exact', '', 'is operationally individual',
 'IF_DOWN', 'port\\s+(\\S+?)\\s+is', 100,
 'port Ethernet1/19 is operationally individual'),
-- 接口CRC错误率超阈值/恢复（华为写法）。object_regex抽InterfaceName，
-- active/clear两条正文结构一致，直接复用同一个正则
('huawei', 'DEVM/1/hwIfMonitorCrcErrorRising_active', 'exact', '', '',
 'CRC_ERROR', 'InterfaceName=([^,)]+)', 100,
 'The CRC error is rising. (InterfaceIndex=6, hwIfMonitorCrcErrorStatistics=536, hwIfMonitorCrcErrorThreshold=3, ..., InterfaceName=GE1/0/6, ...)'),
('huawei', 'DEVM/1/hwIfMonitorCrcErrorRising_clear', 'exact', '', '',
 'CRC_ERROR_CLEAR', 'InterfaceName=([^,)]+)', 100,
 'The CRC error alarm resume. (..., InterfaceName=GE1/0/6, ...)');

-- 不写 rule_id，交给 AUTO_INCREMENT。去重靠 uniq_match
-- (vendor, mnemonic, match_type, pattern, body_match)，重复执行不会插出第二份

-- ============================================================
-- 种子数据：L2 黑名单
--
-- 只放"确定是噪声、解析它纯属浪费"的日志。
-- 能按 mnemonic 配的一律用 scope=mnemonic，走 dict 命中；
-- scope=message 那一串每条日志都会扫，要保持小。
-- ============================================================
INSERT IGNORE INTO syslog_black_list
    (pattern, scope, ip, ignore_case, enabled, descr)
VALUES
('SSHD-6-SESSION_CONNECTED', 'mnemonic', '', 0, 1,
 'SSH 建连过程。登录失败类2026-12-01起整族拉黑，这条同性质'),
('VSHD-5-VSHD_SYSLOG_CONFIG_I', 'mnemonic', '', 0, 1,
 '配置变更的逐条回显，量大且无告警价值'),
('last message repeated', 'message', '', 1, 1,
 'syslog 自身的折叠提示，不带 mnemonic，只能按全文拦'),
('Configuration update aborted', 'message', '', 0, 1,
 '配置回滚的调试输出，不带 mnemonic'),
-- 只拦某台设备：进 (ip, mnemonic) 那张 dict，不参与全量流量
('ETHPORT-5-IF_DOWN_CHANNEL_ADMIN_DOWN', 'mnemonic', '1.1.1.1', 0, 1,
 '该设备成员口人工 shutdown 后持续刷，确认过无影响'),
-- BFD 会话的两条过程记录。这里推翻了之前"移出黑名单、四条连起来能还原
-- 一次邻居震荡的全过程"那个决定（用户已确认）：BFD 的告警价值由 BFD_DOWN /
-- BFD_UP 一对 raise/clear 承担（见 syslog_rule 里 BFD 那节）。剩下这两条既
-- 不是状态变化、也抽不出稳定对象，留着只是噪声：
--   CREATED  'BFD session to neighbor 172.28.2.14 on interface Vlan101 has
--            been created'  会话建立，配置下发/邻居起来时打
--   MOVED    'BFD session 0x4100003c: Installed on LC 1'  板卡间迁移，
--            正文里只有 session ID 和板卡号，没有 neighbor IP，抽不出 peer
--
-- REMOVED 已不在这张表里（2026-12-09）。原判"down 之后的必然结果、不是独立
-- 故障"在端口先死的情况下不成立：STATE_DOWN 不会再来，REMOVED 是 BFD 层
-- 唯一的信号。已改成 BFD_DOWN 的 raise 规则，详见 syslog_rule 里 BFD 那节。
-- 代价：删 BFD 配置/改 neighbor 的人工操作也会开一条 BFD_DOWN。
-- 剩下的代价：只用这两条日志还原不了完整的震荡过程。
('BFD-5-SESSION_CREATED', 'mnemonic', '', 0, 1,
 'BFD会话建立，过程记录非状态变化。真正的状态走BFD_UP(SESSION_STATE_UP)'),
('BFD-5-SESSION_MOVED', 'mnemonic', '', 0, 1,
 'BFD会话在板卡间迁移，正文只有session ID和板卡号，抽不出neighbor对象'),
('LICENSE-6-VIOLATION', 'mnemonic', '', 0, 1,
 'License特性用量超授权数的周期性提示，非故障，每分钟刷一次。容量问题走license审计，不进告警管线'),
-- PoE 端口功率周期回显：几秒一条、每次数值都不一样（Power=2400/1100/3100），
-- 既不是故障也没有回溯价值。现网样本里 58 条，是未命中里量最大的一类。
-- 两个 mnemonic 是同一件事在两个版本上的写法，少配一个那台 S5720 会继续
-- 落 UNKNOWN_MNEMONIC：
--   POE/6/PORTPWR  V600R023（CloudEngine S5735）括号里 key=value
--   POE/6/PORTPW   V200R011（S5720 老 VRP）无括号纯文字，少个 R
('POE/6/PORTPWR', 'mnemonic', '', 0, 1,
 'PoE端口功率周期回显(V600R023)，几秒一条且数值每次都变，无告警与回溯价值'),
('POE/6/PORTPW', 'mnemonic', '', 0, 1,
 'PoE端口功率周期回显(V200R011老VRP写法，少个R)，同上'),
-- 日志文件老化删除。设备自己的日志轮转，和网络状态无关，连回溯价值都没有
-- （要查设备上还剩哪些日志文件直接登上去 dir flash:/logfile/ 看）。
-- 同一件事打两条：(t) 结尾的是 trap、(l) 结尾的是 log，两个 mnemonic 都要拦，
-- 少配一个另一条继续落 UNKNOWN_MNEMONIC。
-- INFO 模块下现网只有这两条，按 mnemonic 精确拦不会牵连别的
('INFO/4/hwICLogFileAging', 'mnemonic', '', 0, 1,
 '日志文件老化删除的trap。设备自身日志轮转，与网络状态无关'),
('INFO/4/IM_LOGFILE_AGING_DELETE', 'mnemonic', '', 0, 1,
 '日志文件老化删除的log，上面那条trap的伴生日志，同一件事打两条'),
-- ---------- 以下 6 条来自历史屏蔽词清单（sql/log_ignore.txt）----------
--
-- 那份清单是上一套系统攒的，判据只有"全文包含"一种，和现在的
-- (scope=mnemonic 走 dict) + (scope=message 线性扫) 两档对不上，所以整份
-- 不导入，只当参考 —— 遇到现网日志时查一下它里面有没有，有就说明之前
-- 已经判过是噪声，省一次判断。
--
-- 这 6 条的特殊之处：它们在清单里，但我们之前给它们配了 syslog_rule
-- 要识别。黑名单在 L2、比 L3 规则早，所以加在这里之后那些规则就永不命中，
-- 对应的事件码变成死码（见文件末尾"死码清单"那一节，列了是哪几个、
-- 以及想恢复时怎么做）。
--
-- 没有删掉那些 syslog_rule：黑名单这一行就是开关 —— 哪天想重新看某一类，
-- 把这里对应的行 enabled=0，L3 的规则和定级原样还在，立刻恢复识别。
-- 规则删了反而要重新配一遍正则。
-- BFD-5-SESSION_REMOVED 原来在这一组里（连同 CREATED / MOVED），2026-12-09
-- 已移出：它改成了 BFD_DOWN 的 raise 规则，见 syslog_rule 里 BFD 那节。
-- 剩下的 CREATED / MOVED 仍在上面 LICENSE-6-VIOLATION 之前那一组 ——
-- 那一组的特点是"规则直接删掉、不保留开关"，和这一批"规则留着当开关"不同
('DAEMON-3-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 'Nexus守底进程杂项消息，现网见到的是NTP丢弃公网扫描报文。非网络故障'),
-- 内核杂项消息，和上面 DAEMON-3-SYSTEM_MSG 是同一类大杂烩 mnemonic。
-- 现网见到的是风扇调速（cctrl_tor_nep_set_fan_speed_pwm，duty_cycle 79）——
-- 风扇随温度自动调转速是正常工作，不是故障。真的风扇坏了走 PSU_FAIL
-- （DEV/1/FAN、DEV/4/FAN）或温度那套（TEMP_ALARM），不靠这条。
--
-- 严重度数字各是一个 mnemonic：txt 第 616 行只有 KERN-2-SYSTEM_MSG，
-- 它那边是全文"包含"所以 KERN-2/KERN-3 都能命中，我们按全名查 dict 不行，
-- 两个都要配。其余严重度（KERN-4/5/6）以后出现了再补。
--
-- 代价：SYSTEM_MSG 是大杂烩，整个 mnemonic 拦掉之后这个严重度下别的内核
-- 消息也一起丢，不再进 UNKNOWN_MNEMONIC 的缺口清单。要保留发现能力就得
-- 改成 scope=message 配具体子串（比如 set_fan_speed_pwm），但那比 dict 贵
('KERN-3-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 '内核杂项消息，现网见到的是风扇自动调速。风扇故障走PSU_FAIL/TEMP_ALARM，不靠这条'),
('KERN-2-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 '内核杂项消息(严重度2)，txt第616行已判为噪声，同族一起配'),
-- MSTP 端口状态迁移。生成树收敛的正常过程：端口 up 之后依次走
-- discarding -> learning -> forwarding，一次插拔就刷三条，
-- 每条都带同一个 PortName，没有告警价值。
--
-- txt 第 10/11 行是老写法 MSTP/4/SET_PORT_LEARNING / SET_PORT_FORWARDING，
-- 判断一致；现网这批是 MSTPLOG_PROPORT_STATE_* 的新写法。两套都配上 ——
-- 混合版本的现网里两种都可能出现，少配一套那批设备继续落 UNKNOWN_MNEMONIC。
--
-- 真正的拓扑变更（根桥切换、BPDU 丢失、环路）有别的 mnemonic，
-- 不在这几条里，拦掉不影响发现环路。syslog_event 里的 STP_TC 目前
-- 一条规则都没有，哪天要配拓扑变更告警再往那个码上挂
('MSTP/4/MSTPLOG_PROPORT_STATE_LEARNING', 'mnemonic', '', 0, 1,
 'MSTP端口进入learning，生成树收敛的中间态'),
('MSTP/4/MSTPLOG_PROPORT_STATE_FORWARDING', 'mnemonic', '', 0, 1,
 'MSTP端口进入forwarding，生成树收敛完成'),
('MSTP/4/MSTPLOG_PROPORT_STATE_DISCARDING', 'mnemonic', '', 0, 1,
 'MSTP端口进入discarding，收敛三态里的第一个，之前日志里见过'),
('MSTP/4/SET_PORT_LEARNING', 'mnemonic', '', 0, 1,
 'MSTP端口learning的老写法，txt第10行已判为噪声'),
('MSTP/4/SET_PORT_FORWARDING', 'mnemonic', '', 0, 1,
 'MSTP端口forwarding的老写法，txt第11行已判为噪声'),
-- ---------- 管理面操作留痕：OPS / CLI / CM 三组 ----------
--
-- 这一批是采集侧自己造的。现网一次采集在同一秒内刷十几条：
-- RESTCONF 登录 -> 开 CLI 终端 -> 执行命令 -> 读回显 -> 登出，
-- 每一步 REQ/RSP 各一条，加上 CLI 的命令留痕和 CM 的认证/下线留痕。
-- 样例里 UserName=eca、SourceAddress=0.0.0.0、DestAddress=127.0.0.1 ——
-- 本机环回，就是采集脚本在干活。
--
-- 这些是审计日志，不是故障。设备上本来就有命令审计（display logbuffer），
-- 走告警管线只会把真告警淹掉 —— 一次采集十几条、几百台设备轮着采。
--
-- txt 里已有 6 条（第 179/216/377/503/507/458/517 行），判断一致。
-- 注意 CM 那两条写法不同：txt 是 CM/5/USER_ACCESSRESULT，
-- 现网是 CM/5/ADMIN_USER_ACCESSRESULT（多了 ADMIN_）。
-- 老系统全文"包含"两种都命中，我们按 mnemonic 全名查 dict 必须各配一条。
--
-- 登录失败没有一起拦：CLI/5/LOGINFAILED 留着没拉黑，但它现在也没有规则 ——
-- 2026-12-01 用户要求不看登录失败，LOGIN_FAIL 的两条规则已删（详见文件
-- 末尾"死码清单"那一节的说明）。这条 mnemonic 现在落 UNKNOWN_MNEMONIC，
-- 不是"能看见"
('OPS/5/OPS_LOGIN', 'mnemonic', '', 0, 1,
 'RESTCONF/OPS连接建立，采集侧每次采集都打。txt第503行'),
('OPS/5/OPS_LOGOUT', 'mnemonic', '', 0, 1,
 'RESTCONF/OPS连接断开。txt第507行'),
('OPS/5/OPS_RESTCONF_REQ', 'mnemonic', '', 0, 1,
 'RESTCONF请求留痕，一次采集刷十几条。txt第179行'),
('OPS/5/OPS_RESTCONF_RSP', 'mnemonic', '', 0, 1,
 'RESTCONF响应留痕，和REQ成对。txt第216行'),
('OPS/5/OPS_OPER_SUCCESS', 'mnemonic', '', 0, 1,
 'OPS操作成功留痕。txt第664行，同族一起配'),
('OPS/5/OPS_OPER_FAIL', 'mnemonic', '', 0, 1,
 'OPS操作失败留痕。txt第586行，同族一起配'),
('CLI/5/CMDRECORD', 'mnemonic', '', 0, 1,
 '命令留痕。设备上有display logbuffer可查，不用进告警。txt第377行'),
('CLI/5/INTER_CMDRECORD', 'mnemonic', '', 0, 1,
 '交互式命令留痕。txt第439行，同族一起配'),
('CLI/5/CMDRECORDFAILED', 'mnemonic', '', 0, 1,
 '命令执行失败留痕。txt第464行，同族一起配'),
('CLI/5/LOGIN', 'mnemonic', '', 0, 1,
 'CLI登录留痕。txt第387行'),
('CLI/5/LOGOUT', 'mnemonic', '', 0, 1,
 'CLI登出留痕。txt第386行'),
('CM/5/ADMIN_USER_ACCESSRESULT', 'mnemonic', '', 0, 1,
 '管理员认证结果留痕（现网写法带ADMIN_）。txt第517行是不带ADMIN_的写法'),
('CM/5/ADMIN_USER_OFFLINERESULT', 'mnemonic', '', 0, 1,
 '管理员下线结果留痕（现网写法带ADMIN_）。txt第458行是不带ADMIN_的写法'),
('CM/5/USER_ACCESSRESULT', 'mnemonic', '', 0, 1,
 '用户认证结果留痕，txt第517行的原写法，一并配上'),
('CM/5/USER_OFFLINERESULT', 'mnemonic', '', 0, 1,
 '用户下线结果留痕，txt第458行的原写法，一并配上'),
-- 漂移限速解除。和 SECE/4/UCSUPPRESS（限速开始）是同一次漂移的两条，
-- 开始那条现在归 MAC_FLAP 事件码（已并入，原MAC_FLAP_SUPPRESS废弃）。
--
-- 解除这条拉黑不配规则，理由：MAC_FLAP 是 stateless，
-- 告警靠 600s 窗口静默自动恢复，不靠这条解除日志驱动 ——
-- 就算配上规则也关不掉告警。而它又没别的用途：要回溯"限速什么时候解除的"，
-- UCSUPPRESS 那条告警自己带了时间和解除时刻（sweep 的 clear_time）。
-- 留着只会汇进 UNKNOWN_MNEMONIC 那条共用告警里（同一设备所有未匹配日志
-- 共用一个指纹），把真缺口盖住
('SECE/4/UCSUPPRESSRESUME', 'mnemonic', '', 0, 1,
 '漂移限速解除。MAC_FLAP靠窗口静默自动恢复，不靠这条驱动'),
-- ---------- LLDP 邻居变化：17 条 ----------
--
-- 现网一次邻居变化刷三条（172.26.1.46 的 GE1/0/23，18:03:37 同一秒）：
--   hwLldpInterfaceNeighborChange   Action=deleted, 带完整邻居信息
--   hwLldpInterfaceRemTablesChange  Action=deleted, Added=0, Deleted=1
--   lldpRemTablesChange             Added=0, Deleted=0, Dropped=0, Aged=1
-- 三条说的是同一件事，只是详细程度递减。
--
-- LLDP 邻居表变化不是故障：对端重启、改端口描述、拔插网线、邻居老化
-- 都会刷。端口真 down 了有 IF_DOWN 那套管，不靠 LLDP 发现。
--
-- txt 里 LLDP 一族有 19 条，17 条能剥出 mnemonic 的全配上 ——
-- 一次配齐，免得以后一个个冒出来。判断和 txt 一致（你这三条在
-- 第 218/382/385 行）。
--
-- 跳过两条剥不出 mnemonic 的，要配得走 scope=message，现网没见过先不配：
--   'LLDP_DUPLEX_INCONSISTENT'  裸子串，没有模块前缀
--   'LLDP邻居数量超限'           中文，英文日志里永不命中
-- 另外 LLDP/5/LLDP_PVID_INCONSISTENT 和 LLDP/5/LLDP_DUPLEX_INCONSISTENT
-- 这两条其实有排查价值（PVID/双工两端不一致是配置错误），但 txt 判了噪声，
-- 跟着走。哪天要用把它们 enabled=0 即可
('LLDP/4/hwLldpInterfaceNeighborChange', 'mnemonic', '', 0, 1,
 'LLDP邻居变化(详细)，txt第218行。对端重启/改描述/拔插都会刷'),
('LLDP/4/hwLldpInterfaceRemTablesChange', 'mnemonic', '', 0, 1,
 'LLDP邻居表变化(带接口)，txt第382行，上面那条的伴生'),
('LLDP/4/lldpRemTablesChange', 'mnemonic', '', 0, 1,
 'LLDP邻居表变化(标准MIB)，txt第385行，同一件事的第三条'),
('LLDP/4/NBRCHGTRAP', 'mnemonic', '', 0, 1,
 'LLDP邻居变化trap，txt第51/52行'),
('LLDP/6/LLDP_CREATE_NEIGHBOR', 'mnemonic', '', 0, 1,
 'LLDP邻居建立，txt第394行'),
('LLDP/6/LLDP_DELETE_NEIGHBOR', 'mnemonic', '', 0, 1,
 'LLDP邻居删除，txt第466行'),
('LLDP/5/LLDP_NEIGHBOR_AGE_OUT', 'mnemonic', '', 0, 1,
 'LLDP邻居老化，txt第402行'),
('LLDP/5/LLDP_PVID_INCONSISTENT', 'mnemonic', '', 0, 1,
 'LLDP两端PVID不一致，txt第371行判为噪声。想查配置错误把这条enabled=0'),
('LLDP/5/LLDP_DUPLEX_INCONSISTENT', 'mnemonic', '', 0, 1,
 'LLDP两端双工不一致，txt第672行判为噪声。想查配置错误把这条enabled=0'),
('LLDP-4-CREATEREM', 'mnemonic', '', 0, 1,
 'LLDP邻居建立(Cisco写法)，txt第286行'),
('LLDP-4-AGEOUTREM', 'mnemonic', '', 0, 1,
 'LLDP邻居老化(Cisco写法)，txt第287行'),
('LLDP-5-NEIGHBOR_NEW', 'mnemonic', '', 0, 1,
 'LLDP新邻居，txt第338行'),
('LLDP-5-NEIGHBOR_GONE', 'mnemonic', '', 0, 1,
 'LLDP邻居消失，txt第315行'),
('LLDP-5-NEIGHBOR_TIMEOUT', 'mnemonic', '', 0, 1,
 'LLDP邻居超时，txt第325行'),
('LLDP-3-MAC_PHY_CFG', 'mnemonic', '', 0, 1,
 'LLDP两端速率/双工配置不符，txt第674行'),
('DAEMON-6-LLDP_NEIGHBOR_UP', 'mnemonic', '', 0, 1,
 'LLDP邻居up，txt第184行'),
('DAEMON-6-LLDP_NEIGHBOR_DOWN', 'mnemonic', '', 0, 1,
 'LLDP邻居down，txt第155/225行'),
-- 华三 LLDP 邻居增删的另一种写法（LLDP/2/DELREM + LLDP/2/CREREM）。
-- 2026-12-08 现网 oob1_mdu12_prod_dc05_m01 GE1/0/4 先 DELREM、3 分钟后
-- CREREM，同 chassis ID 同口，就是邻居老化重建，上面那族说的同一件事。
-- 老系统的 txt 里没这两条，属于新冒出来的写法
('LLDP/2/DELREM', 'mnemonic', '', 0, 1,
 'LLDP邻居删除(华三写法)，与LLDP/6/LLDP_DELETE_NEIGHBOR同类，对端重启/拔插/老化都刷'),
('LLDP/2/CREREM', 'mnemonic', '', 0, 1,
 'LLDP邻居建立(华三写法)，与LLDP/6/LLDP_CREATE_NEIGHBOR同类'),
-- ---------- 接口速率变化通知：7 条 ----------
--
-- 现网样例（172.26.1.45 的 GE1/0/13）：
--   The output rate change ratio exceeded the threshold.
--   (ThresholdPercent = 50, CurrentStatisticalPeriodRate = 64,
--    LastStatisticalPeriodRate = 33133)
-- 上个统计周期 33133、这个周期 64，跌了 99.8% 所以超了 50% 的变化阈值。
--
-- 这是"速率变化率"告警，不是"速率过高"告警 —— 流量正常起落就会触发。
-- 办公网接口早晚峰谷差几十倍很正常，配了只会天天响。
-- 真要看带宽占用走流量监控（query_flow_traffic 那套），不靠 syslog。
--
-- txt 里同类有 6 条（第 71/75/487/489/502/506 行），判断一致，但写法
-- 各不相同 —— 现网这条是 DEVM/5/hwOutputRateChange...，txt 里是
-- DEVM/4/hwIfMonitor...Rising 和 IFPDT/4/...Notice。全配上。
--
-- Input 那条现网还没出现，但 Output 都有了它肯定也会来，一起配
('DEVM/5/hwOutputRateChangeOverThresholdNotice', 'mnemonic', '', 0, 1,
 '出向速率变化率超阈值。流量正常起落就触发，带宽占用走流量监控不走syslog'),
('DEVM/5/hwInputRateChangeOverThresholdNotice', 'mnemonic', '', 0, 1,
 '入向速率变化率超阈值，上面那条的对向，现网还没出现先配上'),
('DEVM/4/hwIfMonitorOutputRateRising_active', 'mnemonic', '', 0, 1,
 '出向速率上升，txt第489行'),
('DEVM/4/hwIfMonitorOutputRateRising_clear', 'mnemonic', '', 0, 1,
 '出向速率上升恢复，txt第487行'),
('DEVM/4/hwIfMonitorInputRateRising_active', 'mnemonic', '', 0, 1,
 '入向速率上升，txt第502行'),
('DEVM/4/hwIfMonitorInputRateRising_clear', 'mnemonic', '', 0, 1,
 '入向速率上升恢复，txt第506行'),
('IFPDT/4/OutputRateChangeOverThresholdNotice', 'mnemonic', '', 0, 1,
 '出向速率变化率超阈值(IFPDT模块写法)，txt第71行'),
('IFPDT/4/InputRateChangeOverThresholdNotice', 'mnemonic', '', 0, 1,
 '入向速率变化率超阈值(IFPDT模块写法)，txt第75行'),
-- SSH 算法协商失败。现网只有 172.21.32.14（edr1_dc09_m01，Cisco 3945
-- IOS 15.4(3)M6a，2016 年编译）在报：服务端只支持 SHA-1 时代的 KEX
-- （group-exchange-sha1 / group14-sha1 / group1-sha1），现代客户端
-- 一个都不认，所以连不上。
--
-- 拦掉是因为它反映的是"这台设备的 IOS 太老"，不是突发故障 ——
-- 每次有人用新客户端连它都刷一条，刷多少次问题都一样。
-- 真要解决是升级 IOS 或在客户端放开旧算法，不是靠告警推动。
--
-- txt 里没有这条，但第 450 行有华为的同义写法
-- SSHS/6/SSHS_ALGORITHM_MISMATCH，判断一致，一起配上。
-- 另外带上 txt 第 667 行的 SSH-4-SSH2_UNEXPECTED_MSG（同属 SSH 协议层异常）
('SSH-3-NO_MATCH', 'mnemonic', '', 0, 1,
 'SSH算法协商失败(Cisco)。老IOS只支持SHA-1时代KEX，是版本能力问题不是故障'),
('SSHS/6/SSHS_ALGORITHM_MISMATCH', 'mnemonic', '', 0, 1,
 'SSH算法不匹配(华为写法)，txt第450行，同义一起配'),
('SSH-4-SSH2_UNEXPECTED_MSG', 'mnemonic', '', 0, 1,
 'SSH2协议层意外报文，txt第667行'),
-- ---------- SHELL / SSHS 登录与命令审计：28 条 ----------
--
-- 现网样例（10.26.252.13，new_csw1_dc19_m01）一次人工登录刷四条：
--   SSHS/6/SSHS_LOG       Accepted password for chensong from 10.33.103.136
--   SSHS/6/SSHS_CONNECT   SSH user chensong connected to the server successfully
--   SHELL/5/SHELL_LOGIN   chensong logged in from 10.33.103.136
--   SHELL/6/SHELL_CMD     Command is dis cu
--
-- 和之前那批 OPS/CLI/CM 一个性质：审计日志不是故障。设备上有
-- display logbuffer 可查，走告警管线只会把真告警淹掉。
--
-- txt 里 SHELL/SSHS 一族 42 条，这里配 28 条（你给的四条在
-- 第 375/381/403/373 行）。
--
-- 故意不拦的 12 条失败/拒绝类，和保留 CLI/5/LOGINFAILED 同一个理由 ——
-- 这些是安全事件，要能看见：
--   SHELL/5/SHELL_LOGINFAIL        SHELL/4/LOGINFAILED
--   SHELL/4/LOGINAUTHFAIL          SHELL/4/CHANGE_PASSWORD_FAIL
--   SHELL/5/SETPASS_FAIL_FIRSTLOGIN
--   SHELL/5/SHELL_CMDDENY
--   SHELL/4/SHELL_CMD_EXECUTEFAIL
--   SSHS/6/SSHS_AUTH_PWD_FAIL      SSHS/6/SSHS_AUTHOR_FAIL
--   SSHS/6/SSHS_INVALID_USERNAME_PWD
--   SSHS/6/SSHS_AUTH_EXCEED_RETRY_TIMES
--   SSHS/5/SSHS_ACL_DENY
-- 它们现在落 UNKNOWN_MNEMONIC。**2026-12-01 起这个口径已被推翻**：用户
-- 明确要求不看登录失败 —— SSH 一族三条已拉黑，LOGIN_FAIL 的两条规则
-- （fortinet logid、fuzzy 规则）已删除、对应 pattern 进了黑名单。上面这
-- 12 条性质相同，按新口径也该拉黑，但它们本批没出现在缺口清单里，所以
-- 暂不动，等再出现时一并处理 —— 不要按老注释把它们接到 LOGIN_FAIL 上，
-- 那个事件码现在没有任何规则指向它
--
-- SHELL/4/SHELL_CMD_MATCHFAIL 原本也在这份"故意不拦"清单里（命令输错/
-- 权限不足被拒绝），用户已确认改为拉黑——不再保留"谁在尝试敏感命令"
-- 这条审计信号，按噪声处理（现网样例大多是管理员打错命令，如
-- dis poe/乱码输入，而不是真正的越权尝试）
('SHELL/4/SHELL_CMD_MATCHFAIL', 'mnemonic', '', 0, 1,
 '命令输错/视图不对被拒绝，原本故意保留的安全审计信号，用户已确认改按噪声拉黑'),
-- H3C 设备重启留痕，和cisco_nx的LOG-6-SYSTEM_MSG同族
('SYSLOG/6/SYSLOG_RESTART', 'mnemonic', '', 0, 1,
 'H3C设备syslog进程重启留痕，设备重启时必打，无告警价值'),
-- 手工ping命令的统计结果留痕，不是自动化探测，是人在排查时自己敲的。
-- 查过 10.26.252.14：没有任何 nqa 配置，logbuffer 里的间隔也不规律
-- （22:42~22:45 四次，包数 3/3/20/5），确认是人敲的不是定时探测
('PING/6/PING_STATISTICS', 'mnemonic', '', 0, 1,
 '手工执行ping命令的统计结果留痕（丢包率等），是操作记录不是告警，真实连通性故障走BFD/接口状态那套'),
-- 同族不同码：带 VPN instance 的 ping 走这个 mnemonic，PING_STATISTICS
-- 的黑名单行拦不住它，之前落在 UNKNOWN_MNEMONIC 缺口清单里
('PING/6/PING_VPN_STATISTICS', 'mnemonic', '', 0, 1,
 'VPN实例内手工ping的统计结果留痕，同PING_STATISTICS，操作记录不是告警'),
('SSHS/6/SSHS_LOG', 'mnemonic', '', 0, 1,
 'SSH登录接受留痕，txt第375行'),
('SSHS/6/SSHS_CONNECT', 'mnemonic', '', 0, 1,
 'SSH连接建立，txt第381行'),
('SSHS/6/SSHS_DISCONNECT', 'mnemonic', '', 0, 1,
 'SSH连接断开，txt第379行'),
('SSHS/6/SSHS_AUTH_SUCCESS', 'mnemonic', '', 0, 1,
 'SSH认证成功，txt第572行'),
('SSHS/6/SSHS_AUTH_TIMEOUT', 'mnemonic', '', 0, 1,
 'SSH认证超时，txt第430行'),
('SSHS/6/SSHS_SCP_OPER', 'mnemonic', '', 0, 1,
 'SCP文件操作留痕，txt第120行'),
('SSHS/6/SSHS_MAC_ERROR', 'mnemonic', '', 0, 1,
 'SSH MAC校验错误，txt第275行'),
('SSHS/6/SSHS_REACH_SESSION_LIMIT', 'mnemonic', '', 0, 1,
 'SSH会话数达上限，txt第428行'),
('SSHS/6/SSHS_VERSION_MISMATCH', 'mnemonic', '', 0, 1,
 'SSH版本不匹配，txt第437行'),
('SSHS/6/SSHS_SRV_UNAVAILABLE', 'mnemonic', '', 0, 1,
 'SSH服务不可用，txt第669行'),
('SHELL/5/SHELL_LOGIN', 'mnemonic', '', 0, 1,
 '用户登录留痕，txt第403行'),
('SHELL/5/SHELL_LOGOUT', 'mnemonic', '', 0, 1,
 '用户登出留痕，txt第378行'),
('SHELL/4/LOGIN', 'mnemonic', '', 0, 1,
 '登录留痕(severity 4写法)，txt第404行'),
('SHELL/4/LOGOUT', 'mnemonic', '', 0, 1,
 '登出留痕(severity 4写法)，txt第405行'),
('SHELL/5/LOGIN', 'mnemonic', '', 0, 1,
 '登录留痕(severity 5写法)，txt第455行'),
('SHELL/5/LOGOUT', 'mnemonic', '', 0, 1,
 '登出留痕(severity 5写法)，txt第457行'),
('SHELL/5/TIMEOUT', 'mnemonic', '', 0, 1,
 '会话超时退出，txt第500行'),
('SHELL/6/SHELL_CMD', 'mnemonic', '', 0, 1,
 '命令留痕，txt第373行。设备上display logbuffer可查'),
('SHELL/5/CMDRECORD', 'mnemonic', '', 0, 1,
 '命令留痕(另一写法)，txt第515行'),
('SHELL/6/SHELL_CMD_INPUT', 'mnemonic', '', 0, 1,
 '命令输入留痕，txt第414行'),
('SHELL/6/DISPLAY_CMDRECORD', 'mnemonic', '', 0, 1,
 'display类命令留痕，txt第376行'),
('SHELL/6/SHELL_CMD_CONFIRM', 'mnemonic', '', 0, 1,
 '命令二次确认留痕，txt第440行'),
('SHELL/6/CMDCONFIRM_RECORD', 'mnemonic', '', 0, 1,
 '命令确认留痕，txt第24行'),
('SHELL/6/CMDCONFIRM_UNIFORMRECORD', 'mnemonic', '', 0, 1,
 '命令确认统一留痕，txt第609行'),
('SHELL/5/USERCONFIRM', 'mnemonic', '', 0, 1,
 '用户确认留痕，txt第70行'),
('SHELL/5/AUTHCMDNONEED', 'mnemonic', '', 0, 1,
 '命令无需授权留痕，txt第103行'),
('SHELL/6/SHELL_SECLOG', 'mnemonic', '', 0, 1,
 'shell安全日志留痕，txt第413行'),
('SHELL/6/CLI', 'mnemonic', '', 0, 1,
 'CLI操作留痕，txt第603行'),
-- 进程崩溃。txt 里没有这条（SYSMGR 只有 4 条配置写入失败类），
-- 是本次自行决定屏蔽的，和之前那些"沿用历史判断"的性质不同。
--
-- 样例：Service "snmpd" (PID 20283) hasn't caught signal 11 (core will be saved)
-- signal 11 = SIGSEGV 段错误。snmpd 崩的那段时间 SNMP 轮询拿不到数据，
-- 采集侧的 devices/ports 表会出现空洞；反复崩通常是 bug 或内存问题，
-- core 文件是给 TAC 开 case 的材料。
--
-- 拦掉之后这类事件在告警侧完全看不见了。要重新看就把这行 enabled=0。
-- 另一个办法是配成 action=ignore（日志留在 alarm_log 可回溯，只是不告警），
-- 但那要先给它配 syslog_rule 和事件码，比直接拦麻烦
('SYSMGR-2-SERVICE_CRASHED', 'mnemonic', '', 0, 1,
 '进程崩溃(signal 11段错误)。本次自行决定屏蔽，txt里没有这条，想恢复改enabled=0'),
-- 崩溃之后存 core 的两个失败步骤，11-30 缺口清单里各出现 1 条，同毫秒同设备：
--   %SYSMGR-3-CORE_OP_FAILED:   Core operation failed: mcore script returned 512.
--   %SYSMGR-2-CORE_SAVE_FAILED: PID 30068 ... sysmgr_logmgr ... failed for srv, ret = 2
-- 正文里的 PID 是变量、不是对象，抽不出指纹；而且上层崩溃 SERVICE_CRASHED
-- 已经拉黑，只留这两个"存 core 失败"没有任何回溯价值。要恢复先放开上面那行
('SYSMGR-3-CORE_OP_FAILED', 'mnemonic', '', 0, 1,
 '崩溃后处理core的脚本执行失败。伴生日志，上层崩溃SERVICE_CRASHED已拉黑'),
('SYSMGR-2-CORE_SAVE_FAILED', 'mnemonic', '', 0, 1,
 '崩溃后存core的命令失败。伴生日志，正文只有PID无对象'),
('DHCP/5/WAITOFFER_TIMEOUT', 'mnemonic', '', 0, 1,
 '设备自身DHCP客户端超时。真失联轮询监控会先报，这条自己不构成故障'),
('SYSMIB/4/CLKCHANGE', 'mnemonic', '', 0, 1,
 '系统时钟变更，NTP对时的正常结果'),
-- 下面四条是同一件事：一次端口 up 这四条一起刷（速率/双工/收向流控/发向流控）。
-- 四条必须一起拦 —— 只拦其中两条，另两条照样进管线，降噪只做一半。
-- 端口本身的 up/down 由 ETHPORT-5-IF_UP 和 IF_DOWN 那几条规则负责，不受影响
('ETHPORT-5-SPEED', 'mnemonic', '', 0, 1,
 '协商速率变化，端口up的伴生日志。一次up刷四条，四条一起拦'),
('ETHPORT-5-IF_DUPLEX', 'mnemonic', '', 0, 1,
 '双工模式变化，端口up的伴生日志'),
('ETHPORT-5-IF_RX_FLOW_CONTROL', 'mnemonic', '', 0, 1,
 '收向流控变化，端口up的伴生日志'),
('ETHPORT-5-IF_TX_FLOW_CONTROL', 'mnemonic', '', 0, 1,
 '发向流控变化，端口up的伴生日志'),
-- Nexus 缓存池水线。这里用 scope=message，不用 scope=mnemonic：
-- mnemonic 能剥出来，但 FAC 段带槽位号和严重度（TAHUSD-SLOT1-4-...），
-- 每个槽位/严重度串都不同，逐条枚举不现实。按全文拦一条就够，
-- 也只有这一种日志会带这个子串。
--
-- pattern 选 BUFFER_THRESHOLD_EXCEEDED 而不是 TAHUSD 或 "Pool-group buffer"：
-- 四个候选子串在现网 2591 条样本里都精确命中同一批 160 条、无误伤，
-- 选这个是因为它自带语义，日后查表的人不用去猜 TAHUSD 是什么。
--
-- 依据：上一套系统 2021-01-22 就拦了这条（sql/log_ignore.json id=1337，
-- 江源远配的，理由"突发流量，不影响业务"）。现网 160/2591 = 6.2%，量不小。
--
-- 注意这条会让 syslog_rule 里那条 fuzzy 规则（映射 BUFFER_THRESHOLD）变成
-- 死码 —— 规则留着当开关，见文件末尾"死码清单"
('BUFFER_THRESHOLD_EXCEEDED', 'message', '', 0, 1,
 'Nexus缓存池超90%水线。突发流量不影响业务（沿用2021年的判断），mnemonic剥不出只能按全文拦'),
-- 接口丢包告警。txt 第 339 行 '01QOS/4/hwXQoSPacketsDropInterfaceAlarm'
-- 是前缀写法，我们的 dict 要 mnemonic 全名，所以 _active / _clear 各一行。
-- 现网 172.26.1.74 的 GE1/0/10 在刷这个：口协商成了 100M、CRC 15580，
-- 突发打满队列就丢。丢包率 0.0099%，对一台办公PC无影响 ——
-- 真要治是换线/换网卡，不是盯告警
('QOS/4/hwXQoSPacketsDropInterfaceAlarm_active', 'mnemonic', '', 0, 1,
 '接口丢包告警。突发打满队列所致，要治是查物理层不是看告警'),
('QOS/4/hwXQoSPacketsDropInterfaceAlarm_clear', 'mnemonic', '', 0, 1,
 '接口丢包恢复，上面那条的伴生日志'),
-- PoE 剩下 3 条，txt 第 40/41/114 行都有。
-- 上面已经配了 PORTPWR/PORTPW（功率回显），PD 插拔走 POE_PD_CHG 规则，
-- 这三条补齐 PoE 这一类：非标PD、PD下电、PSE端口上下电
('POE/4/NONSTANDARDPD', 'mnemonic', '', 0, 1,
 '接到非标PD。办公网终端五花八门，是终端的事不是网络故障'),
('POE/6/PDPOWEROFF', 'mnemonic', '', 0, 1,
 'PD下电。拔设备/PD自己断电都会打，和PDDISCONNECT同类'),
('POE/1/PSE_PORT_ON_OFF_CHANGE', 'mnemonic', '', 0, 1,
 'PSE端口供电开关变化，PoE口日常通断的伴生日志'),
-- 证书类。LOCAL_EXPIRED 原来走 CERT_EXPIRED 事件码按 P3 告警，现在拉黑
-- （事件码和规则留着当开关，见文件末尾"死码清单"）。
-- CA_VALID 来自 txt 第 33 行，一起配上，免得以后又冒出来
('PKI/4/LOCAL_EXPIRED', 'mnemonic', '', 0, 1,
 '设备本地证书过期。影响HTTPS管理/802.1X，但不是网络故障，走证书轮换流程'),
('PKI/4/CA_VALID', 'mnemonic', '', 0, 1,
 'CA证书有效期提示，txt第33行已判为噪声'),
-- Comware 5.20 端口翻动的 trap。和 IFNET/3/LINK_UPDOWN 是同一次翻动的
-- 两条日志，但对象抽出来不一样：
--   trap 的正文是 'Interface 9437224 is Up'      -> ifIndex
--   日志的正文是 'GigabitEthernet1/0/41 link ...' -> 接口名
-- 两个对象不同 -> 指纹不同 -> 一次 down 会开两条告警。
-- 留日志那条、拦 trap：ifIndex 对人没用，看板上显示 9437224 没人认得出
-- 是哪个口，而日志那条直接带可读接口名。
--
-- 注意 mnemonic 只能填到 'IFNET/4/INTERFACE' —— strip_mnemonic 的正则在
-- 斜杠最后一段碰到空格就截断，'IFNET/4/INTERFACE UPDOWN' 实际剥出来是
-- 'IFNET/4/INTERFACE'（和 DEV/1/FAN 同一个坑）
('IFNET/4/INTERFACE', 'mnemonic', '', 0, 1,
 'Comware5.20端口翻动trap，对象是ifIndex不可读。同一次翻动的IFNET/3/LINK_UPDOWN带接口名，留那条'),
-- License 类。上面已有 LICENSE-6-VIOLATION（用量超授权的周期提示），
-- 这两条是 license 缺失/文件丢失的告警，txt 第 282/522 行都判过。
-- 和 VIOLATION 一样：容量与授权的事走 license 审计，不进告警管线
('LICMGR-2-LOG_LIC_MISSING_WARNING', 'mnemonic', '', 0, 1,
 'License缺失告警。授权问题走license审计，不是网络故障'),
('LICMGR-3-LOG_LIC_FILE_MISSING', 'mnemonic', '', 0, 1,
 'License文件丢失，txt第522行已判为噪声，同族一起配'),
-- Smart Licensing 这两条 txt 里没有，本次自行判断。
-- 同属 LICMGR，和上面两条一个归类：授权的事走 license 审计，不进告警管线。
-- COMM_FAILED 那条是连不上 CSLU（Could not resolve host: cslu-local）——
-- 本质是 license 上报通道不通，不影响转发，但要是以后真需要 Smart Licensing
-- 合规上报，这个 DNS 名没解析到是要单独处理的事，不靠告警推
('LICMGR-6-LOG_LICAPP_SMART_GLOBAL_CHANGE', 'mnemonic', '', 0, 1,
 'Smart Licensing全局通知变更，周期性刷（样例里一次repeated 4 times），无告警价值'),
('LICMGR-3-LOG_SMART_LIC_COMM_FAILED', 'mnemonic', '', 0, 1,
 '连不上CSLU(cslu-local域名没解析到)。license上报通道问题，不影响转发，走license审计'),
('LICMGR-6-LOG_LIC_FEATURE_INSTALLED', 'mnemonic', '', 0, 1,
 'license功能安装成功留痕，和上面LICMGR系列同族，设备重启初始化时打'),
-- 和上面COMM_FAILED同一条Smart Licensing上报链路的另一种失败表现：
-- 用量上报发出去了，但没收到平台的确认(ACK)。本质还是上报通道/合规
-- 流程的事，不影响转发，归类和COMM_FAILED一致走license审计
('LICMGR-6-LOG_SMART_LIC_USAGE_NO_ACK', 'mnemonic', '', 0, 1,
 'Smart Licensing用量上报未收到确认(ACK)，和LICMGR-3-LOG_SMART_LIC_COMM_FAILED同一条license合规链路'),
('LICMGR-2-LOG_LIC_USAGE_NO_ACK', 'mnemonic', '', 0, 1,
 'Smart Licensing用量上报未收到确认(ACK)，严重度2的写法，和LICMGR-6-LOG_SMART_LIC_USAGE_NO_ACK同族'),
-- NTP 批量屏蔽（17条，h3c+huawei两家）：
-- stratum层级变化/leap秒变化/选源，是对时过程的正常状态播报，和已有
-- SYSMIB/4/CLKCHANGE(CLOCK_CHG)同族。
-- 同步丢失/失败(SOURCE_LOST/hwNtpSynchronizationFailure_active/
-- NTP_SYNCHRONIZE_STATUS变unsynchronized/hwNtpStateChangeTrap)本来是
-- 真实风险（时钟漂移影响日志时序/证书校验），但用户已确认不开告警，
-- 全部按噪声拉黑，不新建event_code
('NTP/5/NTP_CHANGE_STRATUM', 'mnemonic', '', 0, 1,
 'NTP层级(stratum)变化，H3C写法，对时后的正常状态播报，和SYSMIB/4/CLKCHANGE(CLOCK_CHG)同族'),
('NTP/4/NTP_LOG', 'mnemonic', '', 0, 1,
 'NTP层级变化留痕，H3C另一种严重度写法，和NTP/5/NTP_CHANGE_STRATUM同族'),
('NTP/5/NTP_STRATUM_CHANGE', 'mnemonic', '', 0, 1,
 'NTP层级变化，H3C写法(带冒号无括号变体)，和NTP_CHANGE_STRATUM同族'),
-- 下面两条是严重度 5 的写法。原来只拉了 NTP/4/NTP_LEAP_CHANGE，
-- 现网 new_csw1_dc19_m01 发的是 /5/，拦不住，落在了缺口清单里。
-- CLOCK_CHANGE 这条和已有的 CLOCK_CHG 事件码同族（那个码定级配的是
-- ignore），用户已确认按噪声直接拉黑，不并进 CLOCK_CHG
('NTP/5/NTP_CLOCK_CHANGE', 'mnemonic', '', 0, 1,
 '系统时钟被NTP校准的留痕，对时的正常结果，和SYSMIB/4/CLKCHANGE(CLOCK_CHG)同族，用户已确认拉黑'),
('NTP/5/NTP_LEAP_CHANGE', 'mnemonic', '', 0, 1,
 'NTP leap秒状态变化，严重度5写法，和已拉黑的NTP/4/NTP_LEAP_CHANGE同族'),
('NTP/4/NTP_STRATUM_CHANGE', 'mnemonic', '', 0, 1,
 'NTP层级变化，华为写法，和H3C的NTP_STRATUM_CHANGE同族'),
('NTP/4/STRATUM_CHANGE', 'mnemonic', '', 0, 1,
 'NTP层级变化，华为另一种mnemonic写法(不带NTP_前缀)，同族'),
('NTP/4/NTP_LEAP_CHANGE', 'mnemonic', '', 0, 1,
 'NTP leap秒状态变化，设备时钟元数据更新，非故障'),
('NTP/4/LEAP_CHANGE', 'mnemonic', '', 0, 1,
 'NTP leap秒状态变化，华为另一种写法(不带NTP_前缀)，和NTP_LEAP_CHANGE同族'),
('NTP/4/NTP_PEER_SELE', 'mnemonic', '', 0, 1,
 '系统选中的NTP源变化，正常选源播报'),
('NTP/4/PEER_SELE', 'mnemonic', '', 0, 1,
 '系统选中的NTP源变化，华为另一种写法(不带NTP_前缀)，和NTP_PEER_SELE同族'),
-- 和 PEER_SELE 同族的 H3C 写法，选源播报。现网样例的 from/to 是同一个
-- 地址(10.1.1.9 -> 10.1.1.9)，连源都没真换，纯粹是重新选源的留痕。
-- 老系统 log_ignore.txt 第483行判断一致
('NTP/5/NTP_SOURCE_CHANGE', 'mnemonic', '', 0, 1,
 'NTP源变化播报，H3C写法，和NTP/4/NTP_PEER_SELE同族，现网样例前后是同一个地址'),
('NTP/2/NTP_SYNCHRONIZE_STATUS', 'mnemonic', '', 0, 1,
 'NTP同步状态变化(含变为unsynchronized)，本质是时钟源丢失风险，用户已确认不开告警按噪声拉黑'),
('NTP/3/hwNtpSynchronizationFailure_active', 'mnemonic', '', 0, 1,
 'NTP同步失败trap(华为)，和NTP_SYNCHRONIZE_STATUS同一类风险，用户已确认不开告警'),
('NTP/3/hwNtpSynchronizationFailure_clear', 'mnemonic', '', 0, 1,
 '上面同步失败trap的恢复，同样不开告警'),
('NTP/2/hwNtpStateChangeTrap', 'mnemonic', '', 0, 1,
 'NTP同步状态变化trap(华为OID写法)，和NTP_SYNCHRONIZE_STATUS同一事件的trap版本'),
('NTP/4/SOURCE_LOST', 'mnemonic', '', 0, 1,
 'NTP同步源丢失，华为写法，和hwNtpSynchronizationFailure_active同一类风险，用户已确认不开告警'),
-- 以下6条是cisco_nx设备重启/初始化时的一次性留痕，和故障无关：
-- LOG-6-SYSTEM_MSG(syslogd自身重启)、BCM_USD(芯片驱动通知，FAST REBOOT
-- 开关状态)、USER-2-SYSTEM_MSG(clis命令文件加载进度)、VDC_MGR(虚拟设备
-- 上下文状态机，create pending是启动过程的中间态)、SENSOR-3-SENSOR_MSG1
-- (传感器驱动初始化调用栈，不是真的传感器告警——级别3容易误读成故障，
-- 现网样例是"calling sensor_usd_init"纯函数调用记录)
('LOG-6-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 'syslogd进程自身启动/重启留痕，设备重启时必打，无告警价值'),
('BCM_USD-2-BCM_USD_NOTIFICATION_IMP', 'mnemonic', '', 0, 1,
 '芯片驱动(Broadcom USD)重要状态通知，现网样例是FAST REBOOT开关状态，设备启动过程留痕'),
('USER-2-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 '用户进程杂项消息，现网样例是clis命令文件加载开始/结束，设备启动过程留痕'),
('VDC_MGR-5-VDC_STATE_CHANGE', 'mnemonic', '', 0, 1,
 'VDC(虚拟设备上下文)状态机变化，现网样例是启动过程的create pending中间态'),
('SENSOR-3-SENSOR_MSG1', 'mnemonic', '', 0, 1,
 '传感器驱动初始化留痕(calling sensor_usd_init)，级别3易误读成故障，实际是函数调用记录'),
-- 又一批同一台设备(csw1_corp_cq_m19)开机自检留痕，和上面6条同族：
-- 聚合口创建、风扇/电源自检OK、板卡/主控/VDC上线、syslogd重启、
-- 命令退出配置视图
--
-- 2026-12-03 修正：FAN_STATUS / FANMOD_FAN_OK / PS_STATUS / MOD_STATUS /
-- ACTIVE_SUP_OK 五条移出黑名单。理由不是"启动留痕"判断错了，而是这五条
-- 不止在启动时打：PS_STATUS 带 PS_OK/PS_SHUT 两种状态，10.39.240.117
-- 在 11-28 一天内多次 SHUT/OK 翻转；FAN/MOD/Sup 同理是模块级状态播报。
-- 改为映射 PSU_FAIL/PSU_OK（事件码语义就是电源/风扇/板卡故障），
-- 见上面 cisco_nx 硬件状态那一节
('ETH_PORT_CHANNEL-5-CREATED', 'mnemonic', '', 0, 1,
 '聚合口创建留痕，配置操作记录，不是故障'),
('PLATFORM-5-FAN_DETECT', 'mnemonic', '', 0, 1,
 '风扇模块检测到，设备启动自检留痕'),
('PLATFORM-5-PS_FOUND', 'mnemonic', '', 0, 1,
 '电源模块检测到，设备启动自检留痕'),
-- PLATFORM-2-PS_OK / PS_FANOK 已移出黑名单，改为 syslog_rule 的 PSU_OK
-- 恢复规则（见上面 cisco_nx 电源故障一节），否则电源告警关不掉
('PLATFORM-2-PS_RED_MODE_CHG', 'mnemonic', '', 0, 1,
 '电源冗余模式变化，现网样例是启动后变成non-redundant（单电源在位），非故障状态播报'),
('PLATFORM-4-PFM_PS_RED_MODE_CHG', 'mnemonic', '', 0, 1,
 '电源冗余配置模式变化，和PLATFORM-2-PS_RED_MODE_CHG同族，不同严重度数字'),
('CARDCLIENT-5-MOD_BOOT_PRIMARY', 'mnemonic', '', 0, 1,
 '模块从主分区启动，设备启动过程留痕'),
('CARDCLIENT-2-FPGA_BOOT_PRIMARY', 'mnemonic', '', 0, 1,
 'FPGA从主分区启动，设备启动过程留痕'),
-- MODULE-5-ACTIVE_SUP_OK / PLATFORM-5-MOD_STATUS 已移出黑名单，
-- 见上面 cisco_nx 硬件状态那一节（主控/板卡状态按整机问题记录）
('VDC_MGR-2-VDC_ONLINE', 'mnemonic', '', 0, 1,
 'VDC上线完成，设备启动过程留痕，和VDC_MGR-5-VDC_STATE_CHANGE同族'),
('VDC_MGR-5-VDC_HOSTNAME_CHANGE', 'mnemonic', '', 0, 1,
 'VDC设备名确认，设备启动过程留痕'),
('USER-0-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 '用户进程杂项消息(样例是policer初始化完成)，设备启动过程留痕'),
('SYSLOG-6-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 'syslogd重启留痕，和LOG-6-SYSTEM_MSG同族，是cisco_nx另一种写法'),
('SYSLOG-7-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 'syslogd杂项消息(样例是MTS消息接收)，和SYSLOG-6-SYSTEM_MSG同族'),
('DAEMON-2-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 '守护进程杂项消息(样例是配置二进制恢复留痕)，和DAEMON-3-SYSTEM_MSG同族大杂烩mnemonic'),
('CFGMAN/5/CFGMAN_EXIT_FROM_CONFIGURE', 'mnemonic', '', 0, 1,
 '退出配置视图留痕(H3C写法，带Line/User字段)，和CFGMAN/5/CFGMAN_EXIT同族'),
-- mgmt0带外管理口状态，不是业务转发接口。真管理口断了会影响远程
-- 管理能力，但这条样例是设备启动过程中的瞬态down，而且带外失联
-- 有轮询监控兜底，不靠这条syslog发现
('IM-5-IM_INTF_STATE', 'mnemonic', '', 0, 1,
 'mgmt0管理口状态变化，带外管理面。真失联靠轮询监控先报，不靠这条'),
-- ---------- 批量屏蔽：接口带宽变化 / 第三方管理面审计 / 非原厂光模块（23条）----------
--
-- 带宽变化：聚合口bandwidth值变化，是成员口增减/速率协商后的衍生通知，
-- 不是故障。真要发现聚合口异常，走 IF_DOWN / IF_UP 那套
-- （原 LAG_DOWN 和 LAG_MEMBER_CHG 都已并入，见上面 FOP_CHANGED 的注释）
('ETHPORT-5-IF_BANDWIDTH_CHANGE', 'mnemonic', '', 0, 1,
 '聚合口bandwidth值变化通知，是成员口增减/速率协商的衍生结果，不是故障'),
-- Linux式syslog转发(sudo session opened/closed)，设备自己的操作系统审计，
-- 一次sudo操作刷两条（open+close），和之前拦的OPS/CLI/CM/SHELL/SSHS审计
-- 同一性质：设备上有留痕可查，走告警管线只会被淹掉
('OPENSRC/6/SYSLOG', 'mnemonic', '', 0, 1,
 'Linux子系统syslog转发(如sudo session)，设备自身操作系统审计，非网络故障'),
-- H3C AAA认证流程留痕（LAUNCH发起、SUCCESS成功），一次登录对AUTHEN/
-- AUTHOR/ACCOUNT三阶段各打一对，共6条。和之前的CM/认证结果留痕同族，
-- 失败类(如有)不在这批，故意不拦
('SC/6/SC_AAA_LAUNCH', 'mnemonic', '', 0, 1,
 'AAA认证流程发起(AUTHEN/AUTHOR/ACCOUNT三阶段)，正常登录都会打'),
('SC/6/SC_AAA_SUCCESS', 'mnemonic', '', 0, 1,
 'AAA认证流程成功，和SC_AAA_LAUNCH成对，同族'),
-- SSH/CFGMAN/CFM/HWCM/SHELL 管理面审计，和之前批次（OPS/CLI/CM/SHELL/SSHS）
-- 同一性质的后续补充。其中 CFGMAN_CFGCHANGED / HWCM_TRAPLOG / CFM_SAVE 这几条
-- 带配置变更的EventIndex/ConfigSource——拦掉之后"谁改了配置、什么时候改的"
-- 这类排查将无法从告警库查，只能登设备看 display logbuffer 或配置历史。
-- 用户已确认屏蔽，这里记录影响面供后续查阅
('SSH/6/SSH_LOGIN', 'mnemonic', '', 0, 1,
 'SSH登录成功留痕(华为写法)'),
('SSH/4/TrapLogin', 'mnemonic', '', 0, 1,
 'SSH用户登录trap(H3C写法)'),
('SSH/6/SSH_CONNECTION_CLOSE', 'mnemonic', '', 0, 1,
 'SSH连接关闭留痕(华为写法)'),
-- 和下面已拉黑的 SSH/4/LOGOUT 内容完全一样（正文都是
-- 'STEL user xxx (IP: x.x.x.x) logged out.'），只差严重度数字 6 vs 4
-- 和名字 SSH_LOGOUT vs LOGOUT。数字不同就是两个 mnemonic，
-- dict 查不到彼此，必须单独拉黑
('SSH/6/SSH_LOGOUT', 'mnemonic', '', 0, 1,
 'STEL用户登出留痕，和SSH/4/LOGOUT同一事件的另一种写法(严重度6)'),
('SSH/4/TrapLogoff', 'mnemonic', '', 0, 1,
 'SSH用户登出trap(H3C写法)'),
('CFGMAN/4/TRAP', 'mnemonic', '', 0, 1,
 '配置变更trap(H3C写法)。拦掉后配置变更审计只能查设备本机日志'),
('CFGMAN/5/CFGMAN_CFGCHANGED', 'mnemonic', '', 0, 1,
 '配置变更留痕，带EventIndex/ConfigSource。拦掉后配置变更审计只能查设备本机日志'),
('CFM/5/CFM_SAVECONFIG_SUCCESSFULLY', 'mnemonic', '', 0, 1,
 '配置保存成功留痕(华为写法)'),
('CFGMAN/5/CFGMAN_EXIT', 'mnemonic', '', 0, 1,
 '退出配置模式留痕(H3C写法)'),
('HWCM/4/EXIT', 'mnemonic', '', 0, 1,
 '退出配置模式留痕(华为写法)，和CFGMAN/5/CFGMAN_EXIT同族'),
('SSH/5/SSH_USER_LOGIN', 'mnemonic', '', 0, 1,
 'SSH用户登录成功留痕(H3C写法，带ServiceType/UserName等字段)'),
('SSH/5/SSH_USER_LOGOUT', 'mnemonic', '', 0, 1,
 'SSH用户登出留痕(H3C写法)，和SSH_USER_LOGIN成对'),
-- 非原厂光模块告警：不是单纯噪声，是资产/质保相关信息——设备检测到非H3C
-- 光模块，厂商声明不保证兼容性和维保责任。用户已确认按噪声处理拦掉，
-- 但这台设备用了第三方光模块这件事本身值得记一笔，万一后续该口出问题，
-- 第一个该排除的嫌疑就是这颗模块
('OPTMOD/4/PHONY_MODULE', 'mnemonic', '', 0, 1,
 '检测到非H3C原厂光模块(厂商声明不保证兼容性/维保)。此信息本身有资产价值，按噪声拦掉前请知悉'),
-- 端口down的中间瞬态(Initializing)，几乎总是伴随紧接着的最终down/up，
-- 单独告警是重复噪声
('ETHPORT-5-IF_DOWN_INITIALIZING', 'mnemonic', '', 0, 1,
 '端口down的中间瞬态(Initializing态)，伴随最终IF_DOWN一起打，单独告警是噪声'),
-- 华为日志限频抑制留痕：某条trap(这里是hwMflpVlanLoopPeriodicTrap)打太频繁
-- 被设备自己限速，报的是"抑制动作"本身，不是原始事件。原始trap已有规则
-- (FEI/4/hwMflpVlanLoopPeriodicTrap -> MAC_FLAP)，拦掉这条不影响漂移检测
('INFO/4/SUPPRESS_LOGINFO', 'mnemonic', '', 0, 1,
 '华为日志限频抑制留痕，报"某trap被抑制"而非trap本身，原trap已有规则覆盖'),
-- IPSEC SPI/SA 异常，用户确认不处理，按噪声拦掉
('CRYPTO-4-RECVD_PKT_INV_SPI', 'mnemonic', '', 0, 1,
 'IPSEC收到SPI不对的包，用户确认不处理'),
('CRYPTO-4-IKMP_NO_SA', 'mnemonic', '', 0, 1,
 'IKE消息无对应SA，用户确认不处理'),
('CRYPTO-4-IKMP_BAD_MESSAGE', 'mnemonic', '', 0, 1,
 'IKE消息格式校验失败/畸形，和CRYPTO-4-RECVD_PKT_INV_SPI/IKMP_NO_SA同族IPSEC异常，用户确认不处理'),
-- 样例对端 107.150.117.121 是公网地址，Aggressive mode 协商失败多半是
-- 外部扫描/探测打到 IKE 端口，不是自家隧道。报文开头是 IOS 的序号
-- "65496: "，时间戳正则锚在行首认不出，但 mnemonic 能剥，L2 照样拦得住
('CRYPTO-6-IKMP_MODE_FAILURE', 'mnemonic', '', 0, 1,
 'IKE Aggressive mode协商失败，对端为公网地址，外部扫描探测，同族IPSEC异常，用户确认忽略'),
-- SSH密码认证失败(pam_aaa)，安全审计信号，用户确认按噪声拉黑（和
-- 之前"故意不拦的12条"性质一样，但这次按用户明确指示拉黑）
('AUTHPRIV-3-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 'SSH密码认证失败(pam_aaa)，安全审计信号，用户已确认按噪声拉黑'),
('USER-3-SYSTEM_MSG', 'mnemonic', '', 0, 1,
 '用户进程杂项消息(本次样例是core文件写入失败)，和DAEMON-3-SYSTEM_MSG同族大杂烩mnemonic'),
('CFM/4/SAVE', 'mnemonic', '', 0, 1,
 '用户选择是否保存配置的交互留痕(华为写法)'),
('HWCM/5/TRAPLOG', 'mnemonic', '', 0, 1,
 '配置变更trap(华为写法)，带EventIndex/ConfigSource。拦掉后配置变更审计只能查设备本机日志'),
('SSH/5/SSH_CONNECT_CLOSED', 'mnemonic', '', 0, 1,
 'SSH连接关闭留痕(H3C写法)'),
('SSH/4/AUTHSUCC', 'mnemonic', '', 0, 1,
 'SSH密码认证成功留痕(H3C写法)'),
('SSH/4/LOGIN', 'mnemonic', '', 0, 1,
 'STEL用户登录成功留痕(H3C写法)'),
('SHELL/4/CMD', 'mnemonic', '', 0, 1,
 '命令执行留痕，带完整命令内容(task/ip/user/command字段)。拦掉后无法从告警库审计操作命令'),
('SSH/4/LOGOUT', 'mnemonic', '', 0, 1,
 'STEL用户登出留痕(H3C写法)'),
-- 许可证变更回调，无标准 %FACILITY-SEV-MNEMONIC: 格式，strip_mnemonic
-- 三条正则都剥不出来，只能走 scope=message 全文子串匹配
('License change callback', 'message', '', 0, 1,
 '许可证变更回调通知(clis进程)。无标准mnemonic格式，走全文匹配'),
-- 带 SNMP OID 前缀，信封时间戳格式是"月 日 年 时:分:秒"（如
-- "Nov 14 2026 16:01:50"）的那批报文。
--
-- 根因已修复：l1_prepare.py 的 TS_REGS 加了第4条正则，认得这种"年份
-- 夹在日期和时间中间"的写法（包括带ISO时区偏移如+08:00的变体，见
-- SECE/4/UCSUPPRESS 伴生的 FWM-ETH/4/hwMflpVlanLoopAlarm_clear 样例），
-- 现在 readable=True。但这条黑名单继续保留——这批报文本身没有标准
-- %FACILITY-SEV-MNEMONIC: 结构，只有OID数字串，mnemonic依然剥不出来，
-- readable修复只是让它们能走到L2/L3，不代表能被现有fuzzy规则认出来，
-- 该拦的噪声还是要拦。
--
-- 这不是单一事件类型，是同一个时间戳写法下混杂的几种不同内容：
--   PKI/2/PKILOCALCERTINVALID       本机证书失效（CERT_EXPIRED同族）
--   SRM/3/SFP_EXCEPTION             非认证光模块（OPTMOD/4/PHONY_MODULE同族）
--   L2IFPPI/4/MFLPVLANALARM          MAC漂移（和已有规则FEI/4/hwMflpVlanLoopPeriodicTrap
--                                    是同一类故障的另一种华为mnemonic写法）
--   HWCM/5/TRAPLOG(走这条格式的那批)  配置变更（CFGMAN_CFGCHANGED同族）
--
-- 已核实：MAC漂移这条(OID ...160.3.7)在现网样例里和 SECE/4/UCSUPPRESS
-- 几乎同一毫秒一起打（同一次漂移事件的伴生日志），UCSUPPRESS 走的是
-- 正常的 readable=True 路径，已经配了规则（归 MAC_FLAP，已并入）。
-- 所以拉黑这条 OID 不会让 MAC 漂移检测能力归零，只是丢了这一种写法的
-- 冗余信号。
--
-- 全量核实：现网样本里含 'OID 1' 的 57 条全部 readable=False，
-- 没有一条是已经走正常路径的，拉黑是纯收益，不会误伤现有规则。
--
-- pattern 用 'OID 1' 不用更短的 'OID'：后半截怕和别的正文里出现的
-- "OID"字样（如果有）产生交叉，'OID 1' 后面必然跟 SNMP OID 的数字段，
-- 更精确一点
('OID 1', 'message', '', 0, 1,
 '信封时间戳"月 日 年 时:分:秒"格式未被TS_REGS识别导致PARSE_FAIL的一批报文(PKI证书/SFP光模块/MAC漂移/配置变更等多种内容混杂)，根治需改l1_prepare.py的TS_REGS，先在L2拦掉避免持续落PARSE_FAIL'),
-- LOG-6-SYSTEM_MSG 的"剥不出mnemonic"变体：现网同一条syslogd重启日志
-- 有两种信封写法，带%前缀的能被上面mnemonic维度那条黑名单拦住，不带
-- %前缀(行首只有裸冒号)的strip_mnemonic剥出来是空串，走fuzzy落
-- UNKNOWN_MNEMONIC。用message子串补一条，pattern带上后面的
-- "syslogd"更精确，避免和其他裸冒号开头的报文产生交叉
('LOG-6-SYSTEM_MSG: syslogd', 'message', '', 0, 1,
 'LOG-6-SYSTEM_MSG的裸冒号写法(无%前缀，mnemonic剥不出来)，和mnemonic维度那条黑名单是同一事件的两种信封变体'),
-- cisco_nx设备自身发出的非标准格式日志：进程名小写+冒号(netstack:/
-- stp:)，不是%FACILITY-SEV-NAME:格式，mnemonic剥不出来。而且这条
-- 信封顺序是"hostname在时间戳前面、用冒号分隔"(csw1_corp_cq_m19:
-- 2026 Nov 14...)，PRI_REG/TS_REGS都是^锚定，从行首就匹配不上，
-- 导致readable=False直接判PARSE_FAIL。同一设备同批日志里绝大多数
-- 都带%前缀能正常解析，只有这两条例外，不值得为此改全量热路径的
-- 信封解析逻辑，用message子串直接拦
('netstack: Registration with cli server complete', 'message', '', 0, 1,
 'netstack进程启动留痕，cisco_nx设备启动过程的非标准格式(无%前缀)日志，PARSE_FAIL但非故障'),
('stp: Please note that spanning tree port type is changed', 'message', '', 0, 1,
 'vPC peer-link的STP端口类型变化为network(Bridge Assurance生效提示)，非标准格式(无%前缀)日志，PARSE_FAIL但非故障'),
-- OSPF LSA老化(MaxAge)，H3C写法。标准OSPF生命周期行为——LSA超过
-- MaxAge(3600秒)会被老化触发刷新/清除，不代表邻居down或路由异常。
-- 用户已确认按设备标准行为处理，不单独记录始发路由器(LsdbRouterId)
-- 异常这条线索，真正的邻居失联走OSPF_DOWN
('OSPF/5/MAXAGE_LSA', 'mnemonic', '', 0, 1,
 'OSPF LSA老化(MaxAge)，标准生命周期行为，不代表邻居down或路由异常，用户已确认按噪声拉黑'),
-- vPC 的 layer3 peer-router 固定提示（cisco_nx）。严重度写的是 2，但设备
-- 并没有真去比对两边配置，正文也没有任何可变字段，抽不出告警对象。真正的
-- vPC 故障(peer-link down / peer-keepalive 超时 / vPC 口 suspend)是另外的
-- mnemonic，拦这条不影响发现——但那几个 mnemonic 目前一条规则都没配
('VPC-2-L3_VPC_UNEQUAL_WEIGHT', 'mnemonic', '', 0, 1,
 'vPC启用layer3 peer-router的固定提示，非检测到配置不一致，无可变字段，用户已确认按噪声拉黑'),
-- ===== 2026-11-30 本批新增 4 条 =====
-- 电源冗余模式"恢复到配置模式"。PLATFORM-2-PS_RED_MODE_CHG 和
-- PLATFORM-4-PFM_PS_RED_MODE_CHG（模式变化侧）早已拉黑，这条是它们的
-- 恢复侧，同族一起拦。电源本身的故障/恢复走 PSU_FAIL / PSU_OK
-- （PS_FAIL / PS_ABSENT / PS_DETECT / PS_CAPACITY_CHANGE / PFMA / NOHMS
-- 六条都归在那一对上），冗余模式这个播报不带独立信息
('PLATFORM-2-PS_RED_MODE_RESTORED', 'mnemonic', '', 0, 1,
 '电源冗余模式恢复到配置模式，PLATFORM-2-PS_RED_MODE_CHG/PFM_PS_RED_MODE_CHG的恢复侧，同族一起拦。真电源故障走PSU_FAIL'),
-- H3C 聚合成员口因物理层 down 变 inactive。拉黑的理由是**对象抽不齐**，
-- 不是没有信息量：
--   这条正文写接口缩写名     'Member port XGE1/0/49 of aggregation group BAGG1000'
--   同毫秒的 IFNET/3/PHY_UPDOWN 写全名 'interface Ten-GigabitEthernet1/0/49 changed to down'
-- （已在 172.25.1.112 的 logbuffer 里核实两条同时打）
-- 归 IF_DOWN 就会抽出 'XGE1/0/49' 和 'Ten-GigabitEthernet1/0/49' 两个
-- 对象字符串 = 两个指纹 = 一次链路抖动在看板上出两行告警，而且它的恢复
-- 侧 LAGG/6/LAGG_ACTIVE 只能关掉自己那行，IFNET 开的那行还得另外关。
--
-- 对比华为：LACP/3/LAG_DOWN_REASON_EVENT 和 TRUNK/5/MEMBER_DOWN 的
-- PortName 用的是接口全名，和 PHY_UPDOWN 抽出来一字不差，所以那两条
-- 并进了 IF_DOWN（见 syslog_rule 里那两行）。差别就在厂商写不写缩写。
--
-- 拦掉不丢发现能力：同一次故障的 IFNET/3/PHY_UPDOWN + IFNET/5/LINK_UPDOWN
-- 都已配规则归 IF_DOWN，成员口掉线照样告警、照样能回关。
-- 要把这条救回来，得先给 object_regex 加一层缩写名归一化（XGE ->
-- Ten-GigabitEthernet），那是 L3/L4 的改造，不是配一行规则的事
('LAGG/6/LAGG_INACTIVE_PHYSTATE', 'mnemonic', '', 0, 1,
 'H3C聚合成员口因物理down变inactive。正文写接口缩写名(XGE1/0/49)，与同时刻IFNET/3/PHY_UPDOWN的全名(Ten-GigabitEthernet1/0/49)不同指纹，归IF_DOWN会一次抖动出两行告警。IFNET那两条已覆盖该故障'),
-- NTP leap 秒状态变化的第四种写法。已拉黑的同族三条：
-- NTP/5/NTP_LEAP_CHANGE、NTP/4/NTP_LEAP_CHANGE、NTP/4/LEAP_CHANGE。
-- 这条是 H3C 的 NTP_CHANGE_LEAP（动词位置不同，构词法又一种），
-- 语义完全一样 —— leap indicator 从 3（时钟未同步）变 0（同步正常）
-- 恰恰是对时成功的标志，不是故障
('NTP/5/NTP_CHANGE_LEAP', 'mnemonic', '', 0, 1,
 'NTP leap秒状态变化，H3C的第四种构词写法，和已拉黑的NTP_LEAP_CHANGE/LEAP_CHANGE同族。样例3->0是对时成功的标志'),
-- Eth-Trunk 带宽变化（20G -> 10G）。是聚合口成员减少的伴生播报：
-- 一个 10G 成员掉了，聚合带宽自然减半，真故障已经由 IF_DOWN 报出来
-- （LACP/3/LAG_DOWN_REASON_EVENT 和 TRUNK/5/MEMBER_DOWN 本批刚归进去）。
-- cisco 同族的 ETHPORT-5-IF_BANDWIDTH_CHANGE 已拉黑，一致处理。
-- 代价：丢掉"聚合口当前带宽"这条线索，但 ports 表能查到成员口状态
('IFNET/6/IF_INFO_CHANGE', 'mnemonic', '', 0, 1,
 '华为Eth-Trunk带宽变化(20G->10G)，成员口掉线的伴生播报，真故障已由IF_DOWN覆盖。同族ETHPORT-5-IF_BANDWIDTH_CHANGE已拉黑'),
-- ===== 2026-12-01 本批新增 4 条 =====
--
-- SSH 登录失败三条：**推翻了本文件里"失败/拒绝类要能看见"的既有决定**。
-- 用户明确要求全部拉黑，不接 LOGIN_FAIL。和 AUTHPRIV-3-SYSTEM_MSG
-- (pam_aaa 密码认证失败) 那次是同一个判断，这次范围扩到 SSH 一族。
--
-- 代价说清楚：现在**没有任何一条规则在喂 LOGIN_FAIL**（原来只有
-- fortinet logid 0100032003 和一条无 mnemonic 的 fuzzy 规则），交换机侧
-- 的暴力破解/密码喷洒从告警库看不见了，只能登设备 display logbuffer
-- 或查 ES 归档。上面"故意不拦的 12 条"（SHELL/SSHS 失败类）目前仍
-- 落 UNKNOWN_MNEMONIC，按这次的口径它们也该拉黑，但不在本批范围，
-- 等它们再出现在缺口清单时一并处理。
--
-- 两条是登录失败本体，一条是设备自己的限频汇总：
--   SSH/5/SSH_USER_LOGIN_FAIL   '(ServiceType=SSH, FailedReason=TCP disconnect
--                                from client, UserName=Could not extract user name)'
--   SSH/4/SSH_FAIL              '(IP=172.25.10.27, UserName=, Times=1,
--                                FailedReason=Failed to negotiate the key
--                                exchange algorithm)' —— 算法协商失败，和已拉黑的
--                                SSH-3-NO_MATCH / SSHS/6/SSHS_ALGORITHM_MISMATCH
--                                同性质，是版本能力问题不是攻击
--   SSH/5/SSH_USER_LOGIN_FAIL_SCHD  'Failed to login through SSH 1 time(s) in
--                                last 1 minute(s)' —— 不是独立事件，是设备对上面
--                                那条的限频汇总，同 INFO/4/SUPPRESS_LOGINFO
--
-- 三条样例全部来自 rsw1_poe_corp_hz_m08/m09（办公网 PoE 接入），
-- 20 条量里 8+8+4，源 IP 是内网 172.25.10.27，不是外部扫描。
('SSH/5/SSH_USER_LOGIN_FAIL', 'mnemonic', '', 0, 1,
 'SSH登录失败(华为/H3C写法)。原则上是安全审计信号，用户已明确要求按噪声拉黑，拉黑后交换机侧爆破只能查设备本机日志'),
('SSH/4/SSH_FAIL', 'mnemonic', '', 0, 1,
 'SSH登录失败(华为另一种写法，带IP/UserName/Times/FailedReason)。样例FailedReason是算法协商失败，同族SSH-3-NO_MATCH已拉黑，用户已确认整档拉黑'),
('SSH/5/SSH_USER_LOGIN_FAIL_SCHD', 'mnemonic', '', 0, 1,
 'SSH登录失败的限频汇总("1 time(s) in last 1 minute(s)")，不是独立事件，同INFO/4/SUPPRESS_LOGINFO性质'),
-- NX-OS 启动阶段的配置回放控制播报，正文是固定串 'System ready'，
-- 一个可变字段都没有、抽不出对象。同族 ASCII-CFG-2-CONFIG_REPLAY_STATUS
-- 在 log_ignore.txt 第 306 行，老系统也判过噪声（本条在第 307 行）。
-- 现网 1 条，是设备重启自检留痕，和已拉黑的 SYSLOG/6/SYSLOG_RESTART、
-- LOG-6-SYSTEM_MSG 同一批次的伴生日志
('ASCII-CFG-2-CONF_CONTROL', 'mnemonic', '', 0, 1,
 'NX-OS启动阶段配置回放控制播报，正文固定串System ready无可变字段，设备重启自检留痕'),
-- ===== 2026-12-01 第二批：断掉 LOGIN_FAIL 的两条喂料，并删掉它的规则 =====
--
-- 用户要求"不需要看 LOGIN_FAIL"。上一批拦掉三条 SSH 失败后，这个码还剩
-- 两条规则在喂（syslog_rule 里 fortinet logid 0100032003 和那条 mnemonic=''
-- 的 fuzzy 规则），这批把两条的料源一起断掉。
--
-- **两条 syslog_rule 已直接删除**（见上面 syslog_rule 种子数据那两处注释），
-- 不按别处"规则留着当开关"的做法 —— 这个码用户明确不要，留着只会让查表的
-- 人看到"有规则没数据"。要重新接就重新加规则，正文样例在下面两条的 descr 里。
--
-- 黑名单这两条必须留着：删了的话这些日志会重新落 UNKNOWN_MNEMONIC 缺口清单。
--
-- 1) FortiGate 侧。mnemonic 取 logid（l1_prepare 第三条正则），
--    scope='mnemonic' 走 O(1) dict，不进 message 线性扫那串
('0100032003', 'mnemonic', '', 0, 1,
 'FortiGate管理员登录失败(logid)，正文"Administrator admin login failed from ssh"。用户要求不看LOGIN_FAIL，原规则已删'),
-- 2) sshd 侧。这条报文剥不出 mnemonic（'sshd[1234]: authentication failure
--    for admin'，没有 %FACILITY-SEV-NAME: 结构），dict 查不到，只能走
--    scope='message' 全文子串。这是 message 那串的第 9 条。
--
--    pattern 用裸短语不加 'for'：pam 的常见写法是分号续写
--    'authentication failure; logname= uid=0 ...'，加了 'for' 会漏掉它，
--    而漏掉就是照旧落缺口清单。ignore_case=1 覆盖首字母大写的变体
--    （'last message repeated' 那条本来就是 ignore_case=1，needs_lower
--    已经是 True，这条不额外增加 lower() 开销）。
--
--    代价：这是全文匹配，作用面比原 fuzzy 规则宽 —— 原规则 mnemonic=''，
--    只对剥不出 mnemonic 的报文生效；这条对所有报文生效。以后要是给
--    802.1X / RADIUS 认证失败配规则，而那类正文里也带 'authentication
--    failure'，日志会在 L2 就被丢掉、到不了 L3。核实过 log_config.txt /
--    log_ignore.txt / 本文件，现在没有任何已知厂商日志用这个短语，
--    所以是理论风险；真撞上了就把 pattern 收紧成带 'sshd' 前缀的形式
('authentication failure', 'message', '', 1, 1,
 'sshd/pam登录认证失败(无mnemonic，走全文匹配)，正文"sshd[1234]: authentication failure for admin"。用户要求不看LOGIN_FAIL，原fuzzy规则已删。作用面比原规则宽，配802.1X/RADIUS认证规则前先回看这条'),
-- 华为端口拥塞风险预警，正文只报端口名，无丢包数/利用率等可变字段，
-- 纯风险提示非检测结果。老系统(log_ignore.txt:25, 'QOS/4/CONGESTIONRISK'
-- 少打一个E)也判了拉黑，同mnemonic
('QOSE/4/CONGESTIONRISK', 'mnemonic', '', 0, 1,
 '端口拥塞风险预警，正文只有端口名无数值依据，纯提示非检测结果');

-- ============================================================
-- 种子数据：L8 静默规则模板（三条，全部 enabled=0）
--
-- **执行本文件不会静默任何告警。** 三条都是停用的模板。
--
-- 为什么没有一条 enabled=1：静默规则压的是"该发但不发"的通知，配错的
-- 代价是真故障没人知道，而且表里看起来一切正常。开窗口必须对应一个具体的
-- 变更/工单，不该由建表脚本顺手开出来。
--
-- 写成 enabled=0 的真实行而不是注释，为两件事：
--   1. 加载逻辑能被验证 —— 同 syslog_severity_rule 里那条 BGP_UP 停用示例，
--      确认 enabled 过滤真的在生效
--   2. 要用的时候是 UPDATE 一行、填两个时间戳，不用从注释里拷 SQL 再自己
--      拼字段。割接前手忙脚乱时，少一步拼写就少一个出错的地方
--
-- 启用方式（填真实 epoch 与工单号）：
--   UPDATE syslog_mute_rule SET enabled=1,
--          start_time='1763000000', end_time='1763007200',
--          descr='...工单 CHG-xxx'
--    WHERE rule_id=?;
--
-- 时间用 epoch 秒，end_time 留空=永久静默，判据为空=不限、多字段取与。
--
-- 去重用 WHERE NOT EXISTS 而不是 INSERT IGNORE：syslog_mute_rule 没有
-- 唯一键（同样的判据配不同时间窗是合理的，不该被当成重复），
-- 而 INSERT IGNORE 在没有唯一键的表上不去重，重复执行会插出三份。
-- ============================================================

-- 1) 整机静默模板。本文件里 PSU_FAIL 的两台 oob 就是典型场景：
--    10.39.240.32/33 在 20 分钟样本里各刷了 30 条 FAN 日志，而 PSU_FAIL
--    是 raise、threshold=1，一来就开 P2；syslog_rule 里只配了 FAILURE
--    没配恢复（现网还没拿到恢复日志样例），这条告警开了就关不掉。
--    等备件到货、确认 RMA 工单号再启用 —— 现在写个假窗口比不写更糟
INSERT INTO syslog_mute_rule
    (ip_reg, event_code_reg, object_reg, start_time, end_time, enabled, descr)
SELECT '^10[.]39[.]240[.](32|33)$', '^(PSU_FAIL|FAN_LOW_RPM)$', '', '', '', 0,
       '模板-整机静默：dc07 oob 风扇待换件期间屏蔽，启用前填 start/end 与 RMA 工单号'
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM syslog_mute_rule
                    WHERE descr LIKE '模板-整机静默%');

-- 2) 单接口静默模板。换光模块这类只动一个口的变更用这条，别拿上面那条
--    把整机盖住 —— 同一台设备上别的口真 down 了还得报
INSERT INTO syslog_mute_rule
    (ip_reg, event_code_reg, object_reg, start_time, end_time, enabled, descr)
SELECT '^10[.]16[.]249[.]5$', '^(IF_DOWN|IF_UP)$', '^Ethernet1/6$', '', '', 0,
       '模板-单口静默：换光模块/改配线只动一个接口时用，启用前填 ip/object/时间窗与工单号'
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM syslog_mute_rule
                    WHERE descr LIKE '模板-单口静默%');

-- 3) 整机房静默模板。event_code_reg 故意留空（不限事件码）：断电演练期间
--    电源、风扇、BGP、OSPF、温度什么都会响，一条条列事件码必然漏
INSERT INTO syslog_mute_rule
    (ip_reg, event_code_reg, object_reg, start_time, end_time, enabled, descr)
SELECT '^10[.]19[.]19[.]', '', '', '', '', 0,
       '模板-机房静默：断电演练/整机房割接用，event_code_reg留空不限事件码'
  FROM DUAL
 WHERE NOT EXISTS (SELECT 1 FROM syslog_mute_rule
                    WHERE descr LIKE '模板-机房静默%');