# 联系人与 ACL 协议

Pishoo 提供管理 Router，使用 daccess 判断规则和处理审批。除另有说明外，管理请求经过统一 ACL。Pishoo 根据已认证的 DHTTP/mTLS 连接建立 Visitor，名称和 SubjectId 来自连接身份。

## 路由

| 方法与路径 | 行为 |
| --- | --- |
| GET /std/contact/list | 分页联系人；支持 page、page_size（1–100）、sort、order、search、modified_since |
| GET /std/contact?name=alice.smith~ | 查询指定联系人 |
| 内部 `AccessService::record_outbound_contact` | 仅供宿主记录真实连接确认的出站联系人，不注册 HTTP PUT、不产生授权 |
| PATCH /std/contact?name=alice.smith~ | 修改别称、关系状态或有效期 |
| DELETE /std/contact?name=alice.smith~ | 删除单个联系人及精确主体 ACL |
| DELETE /std/contact | JSON names 非空数组，事务性批量删除 |
| POST /std/contact | 远端本人提交申请；from/to 表达方向，名称与 SubjectId 校验 Visitor |
| GET /std/contact?name=NAME | 管理者读取详情；普通访问者只读取与自身真实主体绑定的最小状态和当前授权 |
| GET /std/acl/review/{id} | 查询调用者的审批状态；记录必须属于 Visitor 的名称及 SubjectId |

Pishoo 补充以下路由，同样先经统一 ACL：

| 方法与路径 | 行为 |
| --- | --- |
| POST /std/contact | 本端发起；JSON from、to、description、requested_capabilities、offered_capabilities，可选 expires_after 或 valid_before；202返回联系人投影 |
| GET /std/contact?name=NAME、GET /std/contact/list | 管理查询合并后台投递状态，未验证主体的意图具有 null id/subject_id、delivery_status 和 delivery_error |

独立 /std/contact/application、/std/contact/status、/std/contact/requests 及刷新/删除任务入口均已移除；旧 /std/contacts、/std/contact/{name} CRUD、/std/contact/self 和 /std/contact/local/* 路由被移除。

## 联系人管理

宿主内部 `record_outbound_contact` 接受 subject_id、alias、class、description、status、requested_access、offers、expires_after、valid_before。description 最多 80 字符；alias 最多 80 字符，不允许控制字符。status 仅 pending 或 active，省略时 pending。name 支持完整名称或以 ~ 结尾的 .dhttp.net 简写，不允许 owner 保留名称。

该内部记录操作在事务中保存完整资源，保持 id、created_at 和已有 ACL。已有 active 不降回 pending，blocked 必须显式通过 PATCH 解除；同名不同 SubjectId 返回 409，不把旧授权转移给新身份。未提供有效期时，已有资源保留到期时间，新资源默认 7 天。requested_access、offers 为声明，最终权限只由 access_rules 决定；不接受写入 granted_access。

PATCH 接受 status、alias、expires_after、valid_before，至少一个字段。空 alias 清除别称；active 接受 pending/transfered 或解除 blocked；blocked 拉黑 active/transfered。拉黑保留拒绝规则与原权限快照；不删除联系人。更改关系状态不等于授予聊天权限。原有最后一位 ACL 管理员保护继续适用。

本端发起申请可以先进入本地投递队列；无能力选择时不探测对端能力或权限。未知对端在首次经认证回执后创建绑定 SubjectId 的 pending 联系人，有无聊天权限都保留在联系人目录。投递任务记录 contact_id 与 SubjectId；联系人删除、重建、换主体或拉黑后不能被旧任务恢复。旧任务在首次认证回执后补全绑定。

远端 application_id 与载荷保持原有幂等规则；已有 active 联系人再次申请能力时保持 active。

## 时间与增量读取

- updated_at：服务端维护的最后修改时间，Unix 秒。
- expires_after：写入参数，从当前时刻起的有效秒数，必须为正整数。
- valid_before：写入参数／响应字段，绝对到期 Unix 秒，写入时须晚于当前时刻。
- expires_after 与 valid_before 二选一；拒绝同时提供及整数溢出。
- modified_since：列表包含 updated_at >= 此值的联系人，保留同一秒内的更新；客户端按名称合并去重。
- 增量列表还返回 deleted: [{name, updated_at}]。首次全量不返回历史删除标记；重建联系人会清除旧标记。

开始同步前记录本端时间作为下一轮边界，并读取全部分页；不能将结束时刻作为边界而漏掉读取期间的修改。删除标记独立于分页返回，客户端去重。数据库内部 expired_after 列及公共 Rust ContactRecord 的原字段保留，HTTP 联系人和申请回执统一序列化为 valid_before。ACL 审批列表的 expired_after 表示待办或未消耗一次额度的到期时间，长期 ACL 无此到期限制。

## 统一 ACL

中间件不按路径跳过判断；内部管理请求也调用 AccessService::auth。默认 deny 与 owner 基线 allow 保留。管理处理器不再次要求 owner。POST /std/contact 的本端申请要求真实所有者名称和主体同时匹配；提供能力时仍核验 PATCH /std/acl/allow 权限，目标使用 name query。

规则仍按方法和路径段前缀匹配，不使用 query 区分授权范围。联系人 GET 通过 GET /std/contact/list 的 ACL 判断是否具有目录管理权；没有目录权限时只允许查询自己的名称且必须匹配已保存的 SubjectId，返回最小关系状态及当前授权。

Named／All 授权面向已验证具名身份或所有访问者，不依赖历史联系人记录的 SubjectId；其 allow 不会因历史主体变更再生成审批。One 针对具体身份的 allow 在同名 SubjectId 变化时转审批。旧组选择器只作为历史规则保留。回执处理器在 ACL 之后继续核对记录归属，不能读取其他身份的记录。

daccess 建库不写入默认 ACL。Pishoo 在首次初始化时写入自身的默认规则。删除这些规则后，重启时也不会补回。本端发起申请时，宿主核验真实所有者及所选授权的写入权限。

其他 ACL 查询、写入、审批、管理员保护及策略优先级除下述审批扩展外沿用上游 0.1.1；见 UPSTREAM_SPEC.md 的相应算法说明，旧路径和旧 SubjectId 广泛 allow 行为以本文为准。

## 业务请求触发审核

调用者直接请求业务接口，由接收方统一 ACL 判断，不先申请能力或探测对方权限。合法请求头 `If-Reviewed` 仅允许单个 `waiting` 或 `break`，缺省为 `break`；非法值或重复头返回 400。ACL allow 正常执行，deny 返回 403；匿名 review 拒绝且不建待办。

- `review + waiting`：只登记内存实时待办并等待原请求；批准后继续执行原业务，拒绝返回 403。请求 Future 取消、适配器超时或进程退出时清理，不将待办落库。适配器须设置有界等待；Pishoo 上限 300 秒。
- `review + break`：保存异步待办，返回 `202 Accepted`、`Cache-Control: no-store` 和 `{"status":"pending_review","review_id":12,"status_url":"/std/acl/review/12"}`。默认待办期限 1 天。调用者稍后重试原业务；可选查询状态，不必先访问联系人状态。

异步待审记录按 `(visitor, visitor_sid, method, api)` 去重。`visitor_sid` 使用 64 位小写十六进制文本，`api` 采用去掉 query 的规范化 ACL 路径。普通请求头、query、正文不参与去重。

### 审批管理与授权范围

`GET /std/acl/review/list` 分别返回 `pending` 和 `expired`。每条记录用 `kind` 区分 `live` 与 `persistent`。实时待办的 `expired_after` 为 `null`，只出现在 `pending`。

`PATCH /std/acl/review/{id}` 接受 `action`（`allow` 或 `deny`）、布尔值 `remember` 和布尔值 `live`。`remember` 和 `live` 默认为 `false`。实时和持久待办使用各自的编号，批准或拒绝实时待办时使用 `live: true`。

`remember=false` 不改 ACL：异步本次允许为 visitor、SubjectId、method、规范化 API 路径提供一个 10 分钟有效的数据库额度，由下一次匹配调用原子消耗；不比较 query、正文或消息 ID，不覆盖子路径。正常 ACL allow 不消耗额度，deny 优先。通过一次鉴权即消耗，不因业务失败、取消或响应丢失退还。同步本次允许／拒绝只完成选中的实时等待请求，不生成异步额度。本次拒绝结束选中异步轮次，所有跟踪该编号的任务停止本轮重试；后续业务可创建新轮次。

`remember=true` 在事务中写入该具名身份对原 method 和规范化 API 路径的普通 allow/deny，更新相同范围的待审记录；提交后更新策略索引并唤醒相同范围的实时等待。长期 ACL 按既有路径段前缀规则匹配，重启后有效，直到显式修改或撤销。

批准时若已知联系人与待审记录的 SubjectId 不符，返回 409。管理员仍可以拒绝该待审记录。仅长期决定为陌生身份建立 pending 身份绑定；所有 API 决定均不接受好友、不隐含授予其他接口。联系人申请／接受及显式初始能力选择使用单独流程，不从 requested_access 合成 API 待审。

状态查询继续校验真实名称与 SubjectId，返回 `status`、`remember` 和 `valid_before`。状态为 pending/allowed/denied/expired/consumed，查询不消耗额度。异步调用方只在 pending 时轮询；allowed/consumed 恢复原操作并重新经过正常鉴权，denied/expired 停止当前任务。一个范围可共享待审编号，但始终只提供一个额度。已结束编号不复用，重复相同决定幂等，冲突决定返回 409。长期决定结果是历史回执；一次额度被相关方法／路径 ACL 修改、联系人身份／状态变更或删除撤销后为 expired。

`DELETE /std/acl/review/{id}` 只删除已过期的 pending 或未消耗且失效的一次允许记录。已消费和已拒绝记录保留结果。

## 数据库结构迁移

`src/sql/schema.sql` 定义 ACL 规则与审核记录。`AccessService::open` 将空独立库初始化为 `PRAGMA user_version = 1`，遇到不可识别的库或不支持的版本时返回错误。嵌入式 `init_schema` 保留宿主的 `user_version`。已发布 Pishoo 的旧 ACL 和联系人数据由宿主迁移入口导入。


## ACL 管理资源

`GET /std/acl/rule/list` 和 `GET /std/acl/rule/{grantee}` 返回 `{"items":[...]}`。用 `PUT` 和 `DELETE /std/acl/rule/{grantee}/{method}` 管理根路径规则，在 URL 后追加资源路径管理其他规则。支持具名身份以及 `?`、`*?`、`**` 选择器。

`GET /std/acl/review/list` 返回 `{"pending":[...],"expired":[...]}`。`GET`、`PATCH` 和 `DELETE /std/acl/review/{id}` 使用正整数审批编号。状态查询继续绑定真实 Visitor 的名称和主体。

`GET /std/acl/permission/list` 由宿主提供，返回按能力组名称索引的对象。包安装与更新会在同一事务中替换能力声明，并保留已有 ACL 授权。
