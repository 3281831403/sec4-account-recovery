账号恢复走的是客服工单，攻击者只凭一个邮箱地址就把别人的账号恢复了，冷却期也没生效：恢复入口必须同时核验多个相互独立的验证通道，在策略规定的冷却窗口内拒绝同一账号重复发起，把请求绑定到发起时的会话和设备，完成时让旧凭据全部失效并写入审计记录，批量处理时每个请求单独判定，任何一个请求的结果都不得影响其他请求。

## 不变量

单通道永远不足以完成恢复。

冷却期内不能重复发起。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 账号安全与身份恢复 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

## 数据约定

store 是普通字典，包含 accounts、recovery_requests、recovery_cooldowns、audit、seq 和 policy。

账号记录包含 credentials 列表，每一项有 id、kind 和 active 三个字段。

恢复请求包含 request_id、account、verified、bound_session、bound_device 和 status 字段，完成时还提交当前 session 和 device 声明。

策略支持 min_channels、cooldown_seconds、require_channel_independence、require_audit、require_session_binding 和 require_device_binding。

## 运行

python -m pytest tests -q