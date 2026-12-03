-- 补丁：cisco_nx 硬件状态播报从 L2 黑名单移出，映射 PSU_FAIL/PSU_OK
--
-- 第一批（电源恢复侧）：PLATFORM-2-PS_OK / PLATFORM-2-PS_FANOK
--   oob_mdu64_prod_dc07_m01 (10.39.240.117) 12-02 22:47 PS2 掉电、
--   23:02 恢复，恢复批次只有 PLATFORM 自己的播报，没有
--   NOHMS_PS_RECOVERED。不映射的话 PSU_FAIL 开出去关不掉。
--
-- 第二批（模块状态播报）：PLATFORM-5-PS_STATUS / PLATFORM-5-FAN_STATUS /
--   PLATFORM-2-FANMOD_FAN_OK / PLATFORM-5-MOD_STATUS / MODULE-5-ACTIVE_SUP_OK
--   这五条原先按 csw1_corp_cq_m19 的开机自检留痕整族拉黑，但 PS_STATUS
--   带 PS_OK/PS_SHUT 两种真实状态（10.39.240.117 在 11-28 一天内多次
--   SHUT/OK 翻转），其余几条是模块级状态。事件码沿用 PSU_FAIL/PSU_OK
--   （语义就是电源/风扇/板卡故障）：PS/FAN 抽编号，板卡/主控按整机
--   （object='-'）记录。
--
-- 和 schema.sql 的关系：内容已折进 schema.sql。
--   用 schema.sql 重建的库 -> 不用执行；有数据要保留的库 -> 执行本补丁。
-- 执行后黑名单/规则 300s 刷新，最多 5 分钟生效。
USE netops;

DELETE FROM syslog_black_list
WHERE scope = 'mnemonic' AND ip = ''
  AND pattern IN (
    'PLATFORM-2-PS_OK',
    'PLATFORM-2-PS_FANOK',
    'PLATFORM-5-PS_STATUS',
    'PLATFORM-5-FAN_STATUS',
    'PLATFORM-2-FANMOD_FAN_OK',
    'PLATFORM-5-MOD_STATUS',
    'MODULE-5-ACTIVE_SUP_OK'
  );

INSERT IGNORE INTO syslog_rule
    (vendor, mnemonic, match_type, pattern, body_match, event_code, object_regex, priority, descr)
VALUES
-- 电源恢复侧：和故障侧抽同一个电源编号 -> 同指纹
('cisco_nx', 'PLATFORM-2-PS_OK', 'exact', '', '',
 'PSU_OK', '[Pp]ower supply\\s+(\\d+)', 100,
 'Power supply 2 ok (Serial number DCA201640MD)，按PSU_FAIL同指纹回关'),
('cisco_nx', 'PLATFORM-2-PS_FANOK', 'exact', '', '',
 'PSU_OK', '[Pp]ower supply\\s+(\\d+)', 100,
 'Fan in Power supply 2 ok，电源恢复时的伴随播报，按PSU_FAIL同指纹回关'),
-- 状态播报：OK 侧 priority 100 先判，非 OK 的兜底走故障侧（priority 200）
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
 'Supervisor 1 is active (Serial number: FDO25431XHN)，主控上线/切换，整机级记录');
