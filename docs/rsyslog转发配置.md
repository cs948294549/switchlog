# rsyslog JSON 转发配置

接收端已经落地的日志，按统一的 JSON 结构再转发一份到下游日志平台。下面的 IP 已做脱敏，实际使用时替换为对应的真实地址。

## 配置全文

```conf
template(name="fwd-json" type="list") {
    constant(value="{")
      constant(value="\"time\":\"")        property(name="timegenerated" dateFormat="rfc3339")
      constant(value="\",\"src_ip\":\"")   property(name="fromhost-ip")
      constant(value="\",\"severity\":\"") property(name="syslogseverity-text")
      constant(value="\",\"facility\":\"") property(name="syslogfacility-text")
      constant(value="\",\"message\":\"")  property(name="rawmsg-after-pri" format="json")
    constant(value="\"}")
}

if not ($fromhost-ip startswith '<源网段前缀>') then @<下游日志平台IP>:5514;fwd-json
```

脱敏对照：

| 占位符 | 含义 |
| --- | --- |
| `<源网段前缀>` | 本机自身接收范围之外的来源网段前缀，例如 `172.30.8.` |
| `<下游日志平台IP>` | 下游 syslog 接收端地址，例如 `10.143.170.1`，端口 `5514` |

## 字段说明

| JSON 字段 | 取值来源 | 说明 |
| --- | --- | --- |
| `time` | `timegenerated` + `dateFormat="rfc3339"` | 本机收到报文的时刻，带时区偏移，不是设备侧发送时间 |
| `src_ip` | `fromhost-ip` | 发送方地址。若前面挂了 UDP 接收，这是报文源 IP；issue 见下方注意事项 |
| `severity` | `syslogseverity-text` | 文本形式，如 `err` / `warning` / `info` |
| `facility` | `syslogfacility-text` | 文本形式，如 `local6` / `kern` |
| `message` | `rawmsg-after-pri` + `format="json"` | 去掉 PRI 后的原始报文；`format="json"` 负责转义引号、反斜杠和换行，否则报文里带引号就会把 JSON 冲坏 |

## 转发规则

`if not ($fromhost-ip startswith '<源网段前缀>') then ...` 是**排除式**写法：只有来源不在指定前缀内的报文才会被转发出去，来自该网段的报文留在本机不转发。

这条规则维护时容易踩的两个点：

1. `startswith` 按字符串前缀匹配，不是按网段。`172.30.8.` 能匹配 `172.30.80.x` 之外的所有 `172.30.8.*`，但也**不会**匹配 `172.30.8` 以外的写法（如带前导空格、或对方用别的地址发来）。要精确到网段，用下面这种写法更稳：

   ```conf
   # v8 语法
   if not ($fromhost-ip == '172.30.8.0/24') then @<下游日志平台IP>:5514;fwd-json
   ```

   注意此时字面量要换成 CIDR，不要再用前缀字符串。

2. `@IP:端口` 是 **UDP** 转发，`@@` 才是 TCP。下游端口 `5514` 一般是 rsyslog 自定义端口，确认对方监听的是哪种协议再决定 `@` 还是 `@@`。

## 上线前检查

```bash
# 语法检查，输出里不能有 error
rsyslogd -N1

# 看实际发出的 JSON 结构，临时把目标换成带 tee 的本地文件也可
tcpdump -i any -n -s0 -A 'udp port 5514'

# 冒烟：从非排除网段发一条
logger -n <本机IP> -P 514 -d "switchlog fwd smoke test"
```

检查要点：

- `rsyslogd -N1` 无报错，且 template 被正确识别（没有 `template not found`）。
- 抓包里每条报文都是合法 JSON，`message` 里的双引号已转义成 `\"`。
- 排除网段的设备日志**没有**出现在下游，非排除网段的**有**。
- 若 `src_ip` 显示的是中继设备地址而不是交换机地址，说明中间还有一层 syslog relay，需要在 relay 上启用 `preserve fromhost` 或改用设备侧直发。

## 注意事项

- `timegenerated` 是接收时刻。设备时钟不准或网络延迟大时，排查问题用它可能对不上设备日志里的时间，必要时改用 `$rawmsg` 里自带的时间或加 `timereported` 字段。
- 某些报文（如无 PRI 的 USR1 测试包）`syslogseverity-text` / `syslogfacility-text` 可能为空，下游入库时要允许空值。
- 报文如果超长被本机截断，转发出去的也是截断后的内容，需要在接收端调整 `$MaxMessageSize`。
- 模板字段顺序固定，下游解析按这个顺序依赖时，增减字段要同步改下游 schema。
