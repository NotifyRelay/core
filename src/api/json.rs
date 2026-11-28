//! 归一结构 JSON 的字段读取。
//!
//! 领域层以 `serde_json::Value` 表达归一结构，导出层在此一次性转为 record 字段。

use serde_json::Value;

/// 读取字符串字段；缺失或非字符串时为 `None`。
pub fn str_or_null(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string())
}

/// 读取字符串字段；缺失或非字符串时为空串。
pub fn str_or_empty(v: &Value, key: &str) -> String {
    str_or_null(v, key).unwrap_or_default()
}

/// 读取整数字段；缺失或非整数时取默认值。
pub fn i64_or(v: &Value, key: &str, default: i64) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap_or(default)
}

/// 读取布尔字段；缺失或非布尔时取默认值。
pub fn bool_or(v: &Value, key: &str, default: bool) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(default)
}
/// 读取数组字段并逐项映射；缺失或非数组时为空列表。
pub fn array_map<T>(v: &Value, key: &str, f: impl Fn(&Value) -> Option<T>) -> Vec<T> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|arr| arr.iter().filter_map(f).collect())
        .unwrap_or_default()
}
