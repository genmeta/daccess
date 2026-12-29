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

## 规则和默认审批

- `set_rule` 和 `remove_rule` 管理直接规则。匹配按最长路径、具体方法和主体选择器排序。已有允许、审批和拒绝优先，包括继承的拒绝。
- `auth` 默认拒绝未命中的请求。`auth_or_review` 和 `auth_permission` 允许宿主在规则未命中且主体一致时核实好友关系。回调同步借用当前事务，不能在回调中联网、获取路由锁或打开另一个写连接。
- `auth_permission` 先比较当前操作和可选的旧协议操作。两边都未命中时，宿主才核对好友关系，返回拒绝、单项审批或所选版本的真实操作匹配。集合用于展示和确认范围。长期决定在事务内逐项保存操作规则，按包、来访者主体、方法和真实路由模板核验，新增的接口不会自动获得权限。
- `change_contact` 把联系人变化、主体绑定和相关授权变更放入同一次提交。删除好友同时撤销相应操作规则、待办及未消费授权。

## 处理决定

`If-Reviewed: waiting` 返回 `AuthResult::Waiting`。原请求持有等待对象，断开或取消时自动注销。异步模式 `break` 返回 `AuthResult::Reviewing`，宿主可用 `PendingReviewResponse` 生成带编号的待审回执。

同一个好友在同一集合快照下的待办合并展示。每个原始请求仍有独立的编号或等待连接。宿主通过 `decide_with` 复核好友和当前操作。长期决定还应核对审批人看到的快照与已加载的声明一致。

- 允许一次只唤醒选定连接，或允许下一次匹配来访者、主体、方法和具体路径的调用。新的一次授权不设倒计时，消费是原子的。旧授权保留原有截止时间。
- 仅拒绝本次结束选中的请求。长期允许或拒绝按确认范围处理，已有显式规则继续生效。
- `review_status` 只向原申请人返回结果。`allows` 只读检查当前直接或继承规则。状态读取和权限复核不会消耗额度。`consumed` 只表示已使用一次授权，业务成功仍须核实业务回执。

## 存储与验证

[基础表](src/sql/schema.sql) 和[权限集合增量迁移](src/sql/migrations/v2_permission_reviews.sql) 由 `init_schema` 幂等安装。嵌入模式保留宿主的数据库版本号。行为示例见[集成测试](tests/core.rs)。

```sh
cargo fmt -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features --all-targets
```
