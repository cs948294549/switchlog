"""
清理过期告警任务

每天清理 alarm_list 中 status=5（系统判定忽略）且创建时间早于 7 天前的记录，
同时删除相关的 alarm_log
"""
import logging
import sys
import time
from pathlib import Path

from db.alarm_db import AlarmDB

logger = logging.getLogger(__name__)


def run():
    """
    清理过期告警任务入口
    """
    logger.info("=" * 60)
    logger.info("开始执行过期告警清理任务")
    logger.info("=" * 60)

    try:
        # 计算 7 天前的时间戳
        seven_days_ago = int(time.time()) - 7 * 86400
        seven_days_ago_str = str(seven_days_ago)

        logger.info(f"清理 7 天前的告警 (时间戳: {seven_days_ago_str})")

        alarm_db = AlarmDB()

        # 第一步：查询要删除的告警
        deleted_list_count = delete_old_alarms(alarm_db, seven_days_ago_str)

        # 第二步：清理过期的 alarm_log
        deleted_log_count = delete_old_alarm_logs(alarm_db, seven_days_ago_str)

        logger.info("=" * 60)
        logger.info(f"过期告警清理完成:")
        logger.info(f"  - 删除 alarm_list 记录: {deleted_list_count} 条")
        logger.info(f"  - 删除 alarm_log 记录: {deleted_log_count} 条")
        logger.info("=" * 60)

    except Exception as e:
        logger.error(f"过期告警清理任务出错: {e}", exc_info=True)


def delete_old_alarms(alarm_db, before_ts_str):
    """
    删除 alarm_list 中 status=5 且创建时间早于指定时间的记录

    :param alarm_db: AlarmDB 实例
    :param before_ts_str: epoch 秒的字符串表示，删除早于这个时间的记录
    :return: 删除的行数
    """
    sql = """
    delete from alarm_list
    where status='5' and create_time < %s
    limit 1000
    """

    total_deleted = 0
    batch_num = 0

    try:
        from db.database import MySQLConnection

        # 分批删除，避免长时间持锁
        while True:
            batch_num += 1
            with MySQLConnection() as conn:
                cursor = conn.cursor
                cursor.execute(sql, (before_ts_str,))
                conn.conn.commit()
                rows_deleted = cursor.rowcount

            if rows_deleted == 0:
                logger.info(f"alarm_list 清理完成，共删除 {total_deleted} 条记录，分 {batch_num - 1} 批")
                break

            total_deleted += rows_deleted
            logger.info(f"第 {batch_num} 批删除 {rows_deleted} 条记录，累计 {total_deleted} 条")

    except Exception as e:
        logger.error(f"删除 alarm_list 失败: {e}", exc_info=True)
        return 0

    return total_deleted


def delete_old_alarm_logs(alarm_db, before_ts_str):
    """
    删除 alarm_log 中早于指定时间的记录

    由于 alarm_log 按 ingest_ts 有索引，分批删除性能较好

    :param alarm_db: AlarmDB 实例
    :param before_ts_str: epoch 秒的字符串表示，删除早于这个时间的日志
    :return: 删除的行数
    """
    total_deleted = 0
    batch_num = 0

    try:
        # 循环调用 delOldAlarmLogs 直到返回 0
        while True:
            batch_num += 1
            # delOldAlarmLogs 单批最多删 10000 行
            rows_deleted = alarm_db.delOldAlarmLogs(before_ts_str, batch=10000)

            if rows_deleted == "failed":
                logger.error(f"第 {batch_num} 批删除失败")
                break

            if rows_deleted == 0:
                logger.info(f"alarm_log 清理完成，共删除 {total_deleted} 条记录，分 {batch_num - 1} 批")
                break

            total_deleted += rows_deleted
            logger.info(f"第 {batch_num} 批删除 {rows_deleted} 条记录，累计 {total_deleted} 条")

    except Exception as e:
        logger.error(f"删除 alarm_log 失败: {e}", exc_info=True)
        return 0

    return total_deleted


if __name__ == "__main__":
    # 单独运行时的配置
    # 确保 logs 目录存在
    Path('logs').mkdir(exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('logs/cleanup_old_alarms.log')
        ]
    )

    try:
        logger.info("手动执行清理任务")
        run()
        logger.info("任务执行完成")
        sys.exit(0)
    except KeyboardInterrupt:
        logger.info("\n任务被用户中断")
        sys.exit(0)
    except Exception as e:
        logger.error(f"任务执行失败: {e}", exc_info=True)
        sys.exit(1)
