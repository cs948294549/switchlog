# Switchlog 定时任务说明

## 概述

参照 central-server 实现的定时任务管理器，支持 cron 和 interval 两种调度方式。

## 文件结构

```
switchlog/
├── core/
│   ├── __init__.py
│   └── scheduler.py           # APScheduler 调度器实例
├── tasks/
│   ├── __init__.py
│   ├── task_manager.py        # 任务管理器
│   └── cleanup_old_alarms.py  # 清理过期告警任务
├── config/
│   ├── config.py              # 添加了 task_enable 和 task_config_file 配置
│   └── task_config.yaml       # 任务配置文件
```

## 配置

### 1. config/config.py

添加了两个配置项：

```python
# ---------------- 定时任务 ----------------
# 定时任务功能开关，True=启用 False=禁用
task_enable = True
# 任务配置文件路径
task_config_file = "config/task_config.yaml"
```

### 2. config/task_config.yaml

定时任务配置文件，支持 cron 和 interval 两种类型：

```yaml
tasks:
  - id: cleanup_old_alarms
    type: cron
    module: tasks.cleanup_old_alarms
    function: run
    schedule: "0 3 * * *"  # 每天凌晨3点执行
    description: "清理7天前的系统判定忽略告警(status=5)及其日志"
    enabled: true
```

## 任务说明

### cleanup_old_alarms - 清理过期告警

**功能**：
- 清理 alarm_list 中 status=5（系统判定忽略）且创建时间早于 7 天前的记录
- 同步删除相关的 alarm_log 记录

**执行时间**：每天凌晨 3 点

**删除逻辑**：
1. 删除 `alarm_list` 表中 `status='5'` 且 `create_time < 7天前` 的记录
2. 删除 `alarm_log` 表中 `ingest_ts < 7天前` 的记录
3. 分批删除（每批 1000/10000 条），避免长时间持锁

**单独运行**：

```bash
cd /Users/weidian/netops/projects/switchlog
python tasks/cleanup_old_alarms.py
```

日志会写入 `logs/cleanup_old_alarms.log`。

## 在 main.py 中启动任务管理器

在 switchlog 的 main.py 中添加以下代码启动任务管理器：

```python
from core.scheduler import scheduler
from tasks.task_manager import task_manager

# 在服务启动时注册并启动定时任务
task_manager.register_all_tasks()
scheduler.start()

# 在服务退出时停止调度器
# ... 主逻辑 ...

# 退出时清理
task_manager.stop_all_tasks()
scheduler.shutdown()
```

## 添加新任务

### 1. 创建任务文件

在 `tasks/` 目录下创建新的任务文件，例如 `tasks/my_task.py`：

```python
import logging

logger = logging.getLogger(__name__)

def run():
    """任务入口函数"""
    logger.info("开始执行任务...")
    # 任务逻辑
    logger.info("任务执行完成")
```

### 2. 在配置文件中注册

在 `config/task_config.yaml` 中添加：

```yaml
tasks:
  - id: my_task
    type: cron
    module: tasks.my_task
    function: run
    schedule: "0 4 * * *"
    description: "我的定时任务"
    enabled: true
```

## Cron 表达式说明

格式：`"分 时 日 月 周"`

示例：
- `"0 2 * * *"` - 每天凌晨2点
- `"*/30 * * * *"` - 每30分钟
- `"0 */2 * * *"` - 每2小时
- `"0 0 * * 0"` - 每周日凌晨
- `"0 3 1 * *"` - 每月1号凌晨3点

## 注意事项

1. **分批删除**：cleanup_old_alarms 任务会分批删除记录，避免长时间持锁影响业务
2. **日志记录**：所有任务都会记录执行日志，便于排查问题
3. **独立运行**：所有任务都支持单独运行测试，不依赖主服务
4. **开关控制**：可通过 config.py 中的 `task_enable` 全局禁用定时任务功能
5. **任务禁用**：可在 task_config.yaml 中设置 `enabled: false` 禁用单个任务
