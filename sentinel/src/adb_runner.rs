//! Runner that executes commands as shell uid through the app's embedded adb client (Kotlin `AdbBridge`).
//! Kotlin contract (static methods on class org.sentinel.logger.AdbBridge):
//!   adbRun(cmd: String, timeoutSecs: Int): String   -> first line "OK" | "TO" | "ERR <msg>", rest = output
//!   adbStreamOpen(cmd: String): Long                -> id >= 0, or -1 on failure
//!   adbStreamLine(id: Long): String?                -> next line; "\u0001" = no line yet; null = stream ended
//!   adbStreamClose(id: Long)
use crate::runner::{RunOut, Runner};
use jni::objects::{GlobalRef, JObject, JValue};
use jni::JavaVM;
use std::sync::mpsc;
use std::time::Duration;

pub struct AdbRunner {
    pub vm: JavaVM,
    pub class: GlobalRef,
}

impl Runner for AdbRunner {
    fn run(&self, cmd: &str, timeout: Duration) -> Result<RunOut, String> {
        let mut env = self.vm.attach_current_thread().map_err(|e| e.to_string())?;
        let jcmd = env.new_string(cmd).map_err(|e| e.to_string())?;
        let class = unsafe { jni::objects::JClass::from_raw(self.class.as_obj().as_raw()) };
        let v = env
            .call_static_method(&class, "adbRun", "(Ljava/lang/String;I)Ljava/lang/String;", &[JValue::Object(&JObject::from(jcmd)), JValue::Int(timeout.as_secs().min(i32::MAX as u64) as i32)])
            .and_then(|v| v.l())
            .map_err(|e| format!("adbRun: {e}"))?;
        let s: String = env.get_string(&v.into()).map_err(|e| e.to_string())?.into();
        let (head, body) = s.split_once('\n').unwrap_or((s.as_str(), ""));
        if let Some(msg) = head.strip_prefix("ERR") {
            return Err(format!("adb:{}", msg.trim()));
        }
        let timed_out = head == "TO";
        let mut out = body.to_string();
        if timed_out {
            out.push_str("\n[timed out]\n");
        }
        Ok(RunOut { out, code: Some(0), timed_out }) // legacy shell service: no exit code (UNVERIFIED)
    }

    fn stream(&self, cmd: &str) -> Result<mpsc::Receiver<String>, String> {
        let (vm, class) = (unsafe { JavaVM::from_raw(self.vm.get_java_vm_pointer()) }.map_err(|e| e.to_string())?, self.class.clone());
        let id = {
            let mut env = self.vm.attach_current_thread().map_err(|e| e.to_string())?;
            let jcmd = env.new_string(cmd).map_err(|e| e.to_string())?;
            let c = unsafe { jni::objects::JClass::from_raw(class.as_obj().as_raw()) };
            env.call_static_method(&c, "adbStreamOpen", "(Ljava/lang/String;)J", &[JValue::Object(&JObject::from(jcmd))])
                .and_then(|v| v.j())
                .map_err(|e| format!("adbStreamOpen: {e}"))?
        };
        if id < 0 {
            return Err("adb: stream open failed".into());
        }
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let mut env = match vm.attach_current_thread() {
                Ok(e) => e,
                Err(_) => return,
            };
            let c = unsafe { jni::objects::JClass::from_raw(class.as_obj().as_raw()) };
            loop {
                let r = env.call_static_method(&c, "adbStreamLine", "(J)Ljava/lang/String;", &[JValue::Long(id)]).and_then(|v| v.l());
                let obj = match r {
                    Ok(o) => o,
                    Err(_) => break,
                };
                if obj.is_null() {
                    break;
                }
                let line: String = match env.get_string(&obj.into()) {
                    Ok(s) => s.into(),
                    Err(_) => break,
                };
                if line == "\u{1}" {
                    continue;
                }
                if tx.send(line).is_err() {
                    break;
                }
            }
            let _ = env.call_static_method(&c, "adbStreamClose", "(J)V", &[JValue::Long(id)]);
        });
        Ok(rx)
    }
}
