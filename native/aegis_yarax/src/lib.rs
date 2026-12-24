use jni::objects::{JByteArray, JClass, JObjectArray, JString};
use jni::sys::{jint, jstring};
use jni::JNIEnv;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use yara_x::{Compiler, Rules, Scanner};

const YARA_X_VERSION: &str = "1.25.0";

fn rules_slot() -> &'static Mutex<Option<Arc<Rules>>> {
    static RULES: OnceLock<Mutex<Option<Arc<Rules>>>> = OnceLock::new();
    RULES.get_or_init(|| Mutex::new(None))
}

fn format_match_entries(matches: yara_x::MatchingRules) -> Vec<String> {
    let mut out = Vec::new();
    for rule in matches {
        let id = rule.identifier().to_string();
        let tags: Vec<&str> = rule.tags().map(|t| t.identifier()).collect();
        let mut desc = String::new();
        for (k, v) in rule.metadata() {
            if k == "description" || (desc.is_empty() && k == "reference") {
                if let yara_x::MetaValue::String(s) = v {
                    desc = s.to_string();
                }
            }
        }
        out.push(format!("{}||{}||{}", id, desc.replace("||", " "), tags.join(",")));
    }
    out
}

fn strings_to_jobject_array<'local>(
    env: &mut JNIEnv<'local>,
    items: &[String],
) -> jni::sys::jobjectArray {
    let string_class = match env.find_class("java/lang/String") {
        Ok(c) => c,
        Err(_) => return std::ptr::null_mut(),
    };
    let arr: JObjectArray =
        match env.new_object_array(items.len() as i32, string_class, JString::default()) {
            Ok(a) => a,
            Err(_) => return std::ptr::null_mut(),
        };
    for (idx, s) in items.iter().enumerate() {
        if let Ok(js) = env.new_string(s) {
            let _ = env.set_object_array_element(&arr, idx as i32, js);
        }
    }
    arr.into_raw()
}

fn compile_source_and_activate(src: &str, out_yarc_path: &str) -> String {
    let mut compiler = Compiler::new();
    compiler.relaxed_re_syntax(true);
    if let Err(e) = compiler.add_source(src) {
        return format!("ERR:{}", e);
    }
    let rules = compiler.build();
    let count = rules.iter().count();
    if count == 0 {
        return "ERR:No valid YARA rules found in file.".to_string();
    }
    let serialized = match rules.serialize() {
        Ok(b) => b,
        Err(e) => return format!("ERR:Serialize failed: {}", e),
    };
    let out_path = Path::new(out_yarc_path);
    if let Some(parent) = out_path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return format!("ERR:Cannot create cache directory: {}", e);
        }
    }
    let tmp_path = format!("{}.tmp", out_yarc_path);
    if let Err(e) = fs::write(&tmp_path, serialized) {
        return format!("ERR:Write failed: {}", e);
    }
    if let Err(e) = fs::rename(&tmp_path, out_yarc_path) {
        let _ = fs::remove_file(&tmp_path);
        return format!("ERR:Rename failed: {}", e);
    }
    if let Ok(mut guard) = rules_slot().lock() {
        *guard = Some(Arc::new(rules));
    }
    format!("OK:{}", count)
}

#[no_mangle]
pub extern "system" fn Java_com_example_engine_YaraXNativeBridge_nativeGetVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string(YARA_X_VERSION)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_example_engine_YaraXNativeBridge_nativeClearRules(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(mut guard) = rules_slot().lock() {
        *guard = None;
    }
}

#[no_mangle]
pub extern "system" fn Java_com_example_engine_YaraXNativeBridge_nativeLoadRulesFile(
    mut env: JNIEnv,
    _class: JClass,
    yarc_path: JString,
) -> jint {
    let path: String = match env.get_string(&yarc_path) {
        Ok(s) => s.into(),
        Err(_) => return -1,
    };
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(_) => return -2,
    };
    let rules = match Rules::deserialize(&bytes) {
        Ok(r) => r,
        Err(_) => return -3,
    };
    let count = rules.iter().count() as jint;
    if let Ok(mut guard) = rules_slot().lock() {
        *guard = Some(Arc::new(rules));
    } else {
        return -4;
    }
    count
}

#[no_mangle]
pub extern "system" fn Java_com_example_engine_YaraXNativeBridge_nativeCompileRulesToFile(
    mut env: JNIEnv,
    _class: JClass,
    source_text: JString,
    out_yarc_path: JString,
) -> jstring {
    let src: String = match env.get_string(&source_text) {
        Ok(s) => s.into(),
        Err(e) => {
            return env
                .new_string(format!("ERR:Invalid source string: {}", e))
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let out_path: String = match env.get_string(&out_yarc_path) {
        Ok(s) => s.into(),
        Err(e) => {
            return env
                .new_string(format!("ERR:Invalid output path: {}", e))
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let result = compile_source_and_activate(&src, &out_path);
    env.new_string(result)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_example_engine_YaraXNativeBridge_nativeCompileYarFileToYarc(
    mut env: JNIEnv,
    _class: JClass,
    yar_path: JString,
    out_yarc_path: JString,
) -> jstring {
    let src_path: String = match env.get_string(&yar_path) {
        Ok(s) => s.into(),
        Err(e) => {
            return env
                .new_string(format!("ERR:Invalid rules file path: {}", e))
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let out_path: String = match env.get_string(&out_yarc_path) {
        Ok(s) => s.into(),
        Err(e) => {
            return env
                .new_string(format!("ERR:Invalid output path: {}", e))
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let src = match fs::read_to_string(&src_path) {
        Ok(s) => s,
        Err(e) => {
            return env
                .new_string(format!("ERR:Unable to read rules file: {}", e))
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let result = compile_source_and_activate(&src, &out_path);
    env.new_string(result)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_example_engine_YaraXNativeBridge_nativeScanFile(
    mut env: JNIEnv,
    _class: JClass,
    target_path: JString,
) -> jni::sys::jobjectArray {
    let path: String = match env.get_string(&target_path) {
        Ok(s) => s.into(),
        Err(_) => return strings_to_jobject_array(&mut env, &[]),
    };
    let rules_arc = match rules_slot().lock() {
        Ok(guard) => match guard.as_ref() {
            Some(r) => Arc::clone(r),
            None => return strings_to_jobject_array(&mut env, &[]),
        },
        Err(_) => return strings_to_jobject_array(&mut env, &[]),
    };
    let mut scanner = Scanner::new(&rules_arc);
    scanner.set_timeout(std::time::Duration::from_secs(10));
    let items = match scanner.scan_file(&path) {
        Ok(res) => format_match_entries(res.matching_rules()),
        Err(_) => Vec::new(),
    };
    strings_to_jobject_array(&mut env, &items)
}

#[no_mangle]
pub extern "system" fn Java_com_example_engine_YaraXNativeBridge_nativeScanBytes(
    mut env: JNIEnv,
    _class: JClass,
    data: JByteArray,
) -> jni::sys::jobjectArray {
    let bytes: Vec<u8> = match env.convert_byte_array(&data) {
        Ok(b) => b,
        Err(_) => return strings_to_jobject_array(&mut env, &[]),
    };
    let rules_arc = match rules_slot().lock() {
        Ok(guard) => match guard.as_ref() {
            Some(r) => Arc::clone(r),
            None => return strings_to_jobject_array(&mut env, &[]),
        },
        Err(_) => return strings_to_jobject_array(&mut env, &[]),
    };
    let mut scanner = Scanner::new(&rules_arc);
    scanner.set_timeout(std::time::Duration::from_secs(5));
    let items = match scanner.scan(&bytes) {
        Ok(res) => format_match_entries(res.matching_rules()),
        Err(_) => Vec::new(),
    };
    strings_to_jobject_array(&mut env, &items)
}
