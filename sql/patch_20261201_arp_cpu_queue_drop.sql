-- 补丁：补三条 UNKNOWN_MNEMONIC 缺口（cisco_nx ARP虚拟IP冲突新码、
-- huawei CPU队列丢包新码、huawei端口拥塞预警拉黑）
--
-- 现网样例：
--   cisco_nx ARP-3-DUP_VADDR_SRC_IP (3条) 源MAC和本地VRRP/HSRP虚拟IP冲突，
--     真实检测结果，新建 ARP_VADDR_CONFLICT。按用户要求 object_type=none、
--     object_regex 留空，不按VLAN/port-channel拆分。
--   huawei SECE/6/QUEUE_DROP (1条) CPU保护策略生效丢包，正文带逐队列
--     DropNumber，新建 CPU_QUEUE_DROP，P3+ignore。和已有 PKT_DISCARD
--     （接口转发丢包）不是同一层面，不并入。
--   huawei QOSE/4/CONGESTIONRISK (1条) 端口拥塞风险预警，正文只有端口名
--     无数值依据，拉黑。老系统 log_ignore.txt:25 的 'QOS/4/CONGESTIONRISK'
--     （少打一个E）同mnemonic也判了拉黑。
--
-- 和 schema.sql 的关系：内容已折进 schema.sql。
--   用 schema.sql 重建的库 -> 不用执行；有数据要保留的库 -> 执行本补丁
USE netops;

INSERT IGNORE INTO syslog_event
    (event_code, state, object_type, window_sec, threshold, clear_code, descr)
VALUES
('ARP_VADDR_CONFLICT', 'stateless', 'none', 600, 1, '',
 '源MAC地址和本地VRRP/HSRP虚拟IP冲突，真实检测结果而非周期性提示'),
('CPU_QUEUE_DROP',    'stateless', 'none', 600, 1, '',
 '华为CPU保护策略生效丢包，正文含逐队列DropNumber。P3+ignore，留痕排障用');

INSERT IGNORE INTO syslog_severity_rule
    (event_code, ip_reg, sysname_reg, severity, action, priority, descr)
VALUES
('CPU_QUEUE_DROP', '', '', 3, 'ignore', 100,
 '华为CPU保护丢包。设备自身保护机制生效的记录，非业务故障信号，留痕用于回溯');

INSERT IGNORE INTO syslog_rule
    (vendor, mnemonic, match_type, pattern, body_match, event_code, object_regex, priority, descr)
VALUES
('cisco_nx', 'ARP-3-DUP_VADDR_SRC_IP', 'exact', '', '',
 'ARP_VADDR_CONFLICT', '', 100,
 'Source address of packet received from 0000.0c9f.f5df on Vlan1503(port-channel4000) is duplicate of local virtual ip, 10.37.32.1'),
('huawei', 'SECE/6/QUEUE_DROP', 'exact', '', '',
 'CPU_QUEUE_DROP', 'SlotId=(\\d+)', 100,
 'Rate of packets to cpu exceeded the QUEUE limit. (SlotId=0, Queue0DropNumber=52, Queue1DropNumber=52, Queue2DropNumber=52, Queue3DropNumber=52,...)');

INSERT IGNORE INTO syslog_black_list
    (pattern, scope, ip, ignore_case, enabled, descr)
VALUES
('QOSE/4/CONGESTIONRISK', 'mnemonic', '', 0, 1,
 '端口拥塞风险预警，正文只有端口名无数值依据，纯提示非检测结果');

-- 执行后自查：
-- SELECT * FROM syslog_event WHERE event_code IN ('ARP_VADDR_CONFLICT','CPU_QUEUE_DROP');  -- 2行
-- SELECT * FROM syslog_severity_rule WHERE event_code='CPU_QUEUE_DROP';                    -- 1行
-- SELECT * FROM syslog_rule WHERE event_code IN ('ARP_VADDR_CONFLICT','CPU_QUEUE_DROP');    -- 2行
-- SELECT * FROM syslog_black_list WHERE pattern='QOSE/4/CONGESTIONRISK';                    -- 1行
--
-- 规则表各层定时刷新，默认 300 秒一轮，等一轮或重启进程
