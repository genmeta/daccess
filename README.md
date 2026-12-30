# daccess

`daccess` 是 DHTTP 的 Rust 访问控制库，库名为 `access_control`。它根据经认证的来访者姓名、主体标识、HTTP 方法和资源路径判断访问权限。宿主负责验证证书、解析路由、查询联系人和提供管理界面。

## 接入

每个身份使用独立的 `AccessService` 和 SQLite 数据库。独立服务通过 `AccessService::open` 打开数据库，已有身份库通过 `from_connection` 接入。宿主负责加载经核实的名称与主体绑定。

```rust
use access_control::{AccessService, SubjectId, Visitor};
use std::collections::HashMap;

fn open_access(
    path: &std::path::Path,
    owner_name: &str,
    owner: SubjectId,
    contacts: HashMap<String, SubjectId>,
) -> Result<AccessService, access_control::Error> {
    AccessService::open(path, owner_name, owner, contacts)
}

fn verified_visitor(name: &str, subject: &str) -> Result<Visitor, access_control::InvalidSubjectId> {
    Ok(Visitor::new(name, SubjectId::parse(subject)?))
}
```

名称和主体必须来自已验证的连接。主体是 64 个小写十六进制字符。匿名访客使用 `None`。宿主不应从请求正文或普通 HTTP 头构造身份。

## 规则范围与优先级

| 范围 | 匹配条件 | 管理方式 |
| --- | --- | --- |
| 路径 `RuleScope::Path` | 先比较当前操作和兼容操作上的路径规则。按最长路径、具体方法和主体选择器匹配，子路径可以继承 | `set_rule` 维护路径规则 |
| 操作 `RuleScope::Operation` | 路径规则均未命中时，按当前好友主体、完整包名、HTTP 方法和实际路由模板匹配，不向子路径扩展 | 长期确认集合后逐项保存，可逐条撤销 |

`list_scoped_rules` 同时返回两类已保存规则。列表中的值不是某一次请求的最终结论。例如，父路径拒绝生效时，原操作授权仍保留，删除父路径拒绝后才可能重新生效。已发布的 `list_rules*` 接口只返回原有的路径规则。

`set_scoped_rule` 要求声明的范围与原记录一致。旧调用者省略范围时，原样保存已有操作不改变授权。更换范围、发布者或主体绑定必须先撤销对应规则，冲突时原记录保持不变。

## 鉴权

- 真实请求调用 [`authorize`](src/service/authorization.rs)，只读检查调用 `check`。两者都先检查路径规则。只有已绑定且主体一致的具名访客未命中时才执行宿主回调。回调同步借用当前事务，不联网、不取路由锁、不打开其他写连接。
- 宿主核实好友关系和当前版本的真实路由，返回 `OnMiss::Deny`、`Review` 或 `Operation`。没有可信目标时拒绝。兼容入口 `auth`、`auth_scoped` 和 `auth_translated` 保留 0.3.0 的调用方式，普通未命中默认拒绝。
- [审批范围](src/permission.rs)由完整包名、版本、集合键及排序去重后的方法和路径模板组成。标题单独保存，改名或调整成员顺序不影响待办和额度。长期授权按具体操作执行，新增成员需重新授权。
- `change_contact` 把联系人变化、主体绑定和相关授权变更放入同一次提交。删除好友同时撤销相应操作规则、待办及未消费授权。

## 处理决定

`If-Reviewed: waiting` 返回 `AuthResult::Waiting`。原请求持有等待对象，断开或取消时自动注销。异步模式 `break` 返回 `AuthResult::Reviewing`，宿主可用 `PendingReviewResponse` 生成带编号的待审回执。

同一个好友在同一集合快照下的待办合并展示。每个原始请求仍有独立的编号或等待连接。原有的 `list_pending_reviews` 和 `list_expired_reviews` 继续返回单条 `ReviewItem`。展示集合时使用 `list_pending_review_groups` 和 `list_expired_review_groups`，从 `ReviewGroup.item` 取得原始回执。宿主通过 `decide_with` 复核好友和当前操作。长期决定还应核对审批人看到的快照与已加载的声明一致。

- 允许一次只唤醒选定连接，或允许下一次匹配来访者、主体、方法和具体路径的调用。新的一次授权不设倒计时，消费是原子的。旧授权保留原有截止时间。
- 仅拒绝本次结束选中的请求。长期允许或拒绝按确认范围处理，已有显式规则继续生效。
- `review_status` 只向原申请人返回结果。状态读取和权限复核不会创建待办或消耗额度。`consumed` 只表示已使用一次授权，业务成功仍须核实业务回执。
- 旧协议操作或当前操作命中普通规则后，原好友默认待办和对应的未用额度失效。长期决定只完成确认过的集合，其他版本中已经命中同一操作规则的待办失效。处理失效编号时应刷新列表。

## 存储与验证

[已发布的 v1 结构](src/sql/schema.sql)和[就地升级脚本](src/sql/migrations/v2_permission_reviews.sql)共同定义两张业务表。新库和已发布旧库使用同一套定义。

- `access_rule` 保留原编号、主体、方法、路径、效果及创建和更新时间，增加完整包名和访客主体标识，共 9 个存储列。两个绑定值必须一起存在或一起缺省。`scope` 是只读计算列。两者都缺省时为可继承的 `path`，都有值时为仅匹配实际操作的 `operation`。静态接口也可以是操作规则。相同的 `(grantee, method, api)` 只有一条规则。操作授权须先撤销才能换绑。
- `access_review` 保留原 15 列，只增加 `permission_snapshot`。快照只保存请求行无法还原的审批依据，包括适用时的包、实际命中的参数模板、集合成员及展示标题、旧协议等价操作。静态路由直接复用请求路径。标题不参与授权比较。历史回执的快照为空。
- 审批截止、历史授权截止、决定、消费、撤销和最后更新时间各自有独立含义。重启、重复请求和撤销不会重置历史授权的期限或消费状态。

[迁移入口](src/service/schema.rs)只接受已发布 v1 和当前 v2 结构，校验表、索引与触发器定义。独立数据库由 daccess 管理版本，嵌入模式由宿主管理版本。遇到实验结构、残缺约束或不支持的外部依赖时拒绝升级，原数据保留。旧规则的编号沿用原值，列名从 `id` 改为 `rule_id`，防止旧版嵌入读取器把操作权限当成路径权限。升级前停止旧进程并备份。旧程序回退需要恢复升级前的备份，不得调低版本号。见[存储测试](tests/review_storage.rs)。

```sh
cargo fmt -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features --all-targets
```
