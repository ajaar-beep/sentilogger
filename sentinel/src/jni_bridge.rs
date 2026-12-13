//! JNI entry points for the Android wrapper (feature "android").
//! Kotlin side: package org.sentinel.logger, object Core { external fun nativeStart(path: String): String; external fun nativeStop() }
use crate::{config::SentinelConfig, engine::Engine};
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use crate::{adb_runner::AdbRunner, runner::Runner};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

static ENGINE: Mutex<Option<Engine>> = Mutex::new(None);

fn start(path: &str, extra: HashMap<String, Arc<dyn Runner>>) -> Result<(), String> {
    let cfg = SentinelConfig::load(path)?;
    let mut g = ENGINE.lock().map_err(|_| "engine lock poisoned".to_string())?;
    if g.is_some() {
        return Err("already running".into());
    }
    *g = Some(Engine::start_with(cfg, extra)?);
    Ok(())
}

/// returns "" on success, otherwise the error text
#[no_mangle]
pub extern "system" fn Java_org_sentinel_logger_Core_nativeStart<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, path: JString<'l>) -> jstring {
    let res = (|| -> Result<(), String> {
        let p: String = env.get_string(&path).map_err(|e| e.to_string())?.into();
        let vm = env.get_java_vm().map_err(|e| e.to_string())?;
        let adb_class = env.find_class("org/sentinel/logger/AdbBridge").map_err(|e| e.to_string())?;
        let class = env.new_global_ref(adb_class).map_err(|e| e.to_string())?;
        let mut extra: HashMap<String, Arc<dyn Runner>> = HashMap::new();
        extra.insert("adb".into(), Arc::new(AdbRunner { vm, class }));
        start(&p, extra)
    })();
    env.new_string(res.err().unwrap_or_default()).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_org_sentinel_logger_Core_nativeStop<'l>(_env: JNIEnv<'l>, _c: JClass<'l>) {
    if let Ok(mut g) = ENGINE.lock() {
        if let Some(mut e) = g.take() {
            e.stop();
        }
    }
}

/// newline-joined commands the helper may run, or "" on error
#[no_mangle]
pub extern "system" fn Java_org_sentinel_logger_Core_nativeAllowlist<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, path: JString<'l>) -> jstring {
    let out = (|| -> Result<String, String> {
        let p: String = env.get_string(&path).map_err(|e| e.to_string())?.into();
        Ok(SentinelConfig::load(p)?.helper_commands().join("\n"))
    })()
    .unwrap_or_default();
    env.new_string(out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}
