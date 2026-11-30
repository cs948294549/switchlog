-- 补丁：Nexus 缓存池 / TCAM 水线两条规则恢复成批量（mnemonic='' + contains）
--
-- 背景：这两条 mnemonic 的 FAC 段带槽位号和严重度（TAHUSD-SLOT1-4-... /
-- ACLQOS-SLOT1-4-...），从配上那天起一直落 UNKNOWN_MNEMONIC —— 因为
-- _pick() 当时只在 mnemonic 为空时才查批量规则，mnemonic 剥得出来就走
-- exact 表，批量规则永远轮不到。
--
-- 当次的修法是改代码：pipeline/l3_parser.py 里 exact 表没接住时，
-- 批量规则改用 pattern 对 mnemonic 串做子串/正则匹配。规则本身维持
-- mnemonic='' 的批量形态，schema.sql 也是这个状态。
--
-- 和 schema.sql 的关系：schema.sql 里本来就是这两条批量规则，用 schema.sql
--   重建的库不用执行本补丁。本补丁只处理"有人按旧思路手工改成过 exact
--   变体"的库 —— 先删掉这些变体，再补回批量行。
--
-- 部署顺序：先执行本补丁、再部署新版 l3_parser.py。反过来的话，旧代码
--   配上批量规则还是永远不命中，两条日志继续落 UNKNOWN_MNEMONIC。
USE netops;

-- 1) 清掉可能存在的 exact 变体（旧方案是按槽位号枚举）
DELETE FROM syslog_rule
 WHERE vendor = 'cisco_nx'
   AND event_code IN ('BUFFER_THRESHOLD', 'TCAM_THRESHOLD')
   AND mnemonic <> '';

-- 2) 补回批量规则。字段顺序：vendor, mnemonic, match_type, pattern,
--    body_match, event_code, object_regex, priority, descr
INSERT IGNORE INTO syslog_rule
    (vendor, mnemonic, match_type, pattern, body_match,
     event_code, object_regex, priority, descr)
VALUES
('cisco_nx', '', 'contains', 'BUFFER_THRESHOLD_EXCEEDED', '',
 'BUFFER_THRESHOLD', 'Module\\s+(\\d+)', 300,
 '%TAHUSD-SLOT1-4-BUFFER_THRESHOLD_EXCEEDED: Module 1 Instance 0 Pool-group buffer 90 percent threshold is exceeded!'),
('cisco_nx', '', 'contains', 'ACLQOS_OVER_THRESHOLD', '',
 'TCAM_THRESHOLD', '', 300,
 '%ACLQOS-SLOT1-4-ACLQOS_OVER_THRESHOLD: Inst 0 Tcam 2 Bank 0 (IPV4 RACL [racl]) usage has reached its threshold');

-- 执行后自查：应有 2 行，且 mnemonic 都为空
-- SELECT rule_id, mnemonic, match_type, pattern, event_code
--   FROM syslog_rule
--  WHERE vendor='cisco_nx'
--    AND event_code IN ('BUFFER_THRESHOLD', 'TCAM_THRESHOLD');
--
-- BUFFER_THRESHOLD 仍会被 L2 黑名单（scope=message, BUFFER_THRESHOLD_EXCEEDED）
-- 拦住，这是既定判断，补丁不改黑名单；TCAM_THRESHOLD 补丁后应能正常入库。
--
-- 规则表各层定时刷新，默认 300 秒一轮，等一轮或重启进程。
