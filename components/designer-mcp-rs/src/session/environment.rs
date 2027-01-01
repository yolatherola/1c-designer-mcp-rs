//! Validate the effective Windows directories before reserving work and again
//! at process creation. Archived reviews never construct a launch environment.
use super::{Check, Path, local, need, wide};
use std::collections::BTreeMap;

type Vars = BTreeMap<&'static str, String>;
const COMMON: &[(&str, &str)] = &[
    ("SYSTEMROOT", "PLATFORM_ENV_SYSTEMROOT"),
    ("WINDIR", "PLATFORM_ENV_WINDIR"),
    ("PROGRAMDATA", "PLATFORM_ENV_PROGRAMDATA"),
    ("USERPROFILE", "PLATFORM_ENV_USERPROFILE"),
];
const PROFILE: &[(&str, &str)] = &[
    ("APPDATA", "PLATFORM_ENV_APPDATA"),
    ("LOCALAPPDATA", "PLATFORM_ENV_LOCALAPPDATA"),
    ("TEMP", "PLATFORM_ENV_TEMP"),
    ("TMP", "PLATFORM_ENV_TMP"),
];

pub(crate) fn refused(code: &str) -> bool {
    code == "PLATFORM_ENV_INVALID" || COMMON.iter().chain(PROFILE).any(|&(_, err)| code == err)
}

fn collect(mut get: impl FnMut(&str) -> Option<String>) -> Vars {
    // Do not pass credentials, language startup settings or inherited search paths.
    let mut env = BTreeMap::new();
    for key in [
        "ALLUSERSPROFILE",
        "APPDATA",
        "COMPUTERNAME",
        "COMSPEC",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "PROCESSOR_ARCHITECTURE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERDOMAIN",
        "USERNAME",
        "USERPROFILE",
        "WINDIR",
    ] {
        if let Some(v) = get(key) {
            env.insert(key, v);
        }
    }
    env
}

fn validate(vars: &Vars, keys: &[(&str, &'static str)]) -> Check<()> {
    for &(key, code) in keys {
        let value = vars.get(key).ok_or(code)?;
        let dir = Path::new(value);
        need(!value.contains(['\0', '\r', '\n', '"']), code)?;
        local(dir).map_err(|_| code)?;
        need(dir.is_dir(), code)?;
    }
    Ok(())
}

fn common(vars: &Vars) -> Check<()> {
    validate(vars, COMMON)?;
    let system = &vars["SYSTEMROOT"];
    need(!system.contains(';') && Path::new(system).join("System32").is_dir(),
        "PLATFORM_ENV_SYSTEMROOT")?;
    need(vars["WINDIR"].eq_ignore_ascii_case(system), "PLATFORM_ENV_WINDIR")
}

// Repository and qualification jobs create their own temp and app data folders
// after the claim. Never require the unrelated parent paths in that case.
pub(crate) fn check_private() -> Check<()> {
    common(&collect(|k| std::env::var(k).ok()))
}

pub(crate) fn check_inherited() -> Check<()> {
    block(None).map(|_| ())
}

pub(super) fn block(private: Option<&Path>) -> Check<Vec<u16>> {
    encode(collect(|k| std::env::var(k).ok()), private)
}

fn encode(mut env: Vars, private: Option<&Path>) -> Check<Vec<u16>> {
    common(&env)?;
    if let Some(base) = private {
        for (key, leaf) in [
            ("APPDATA", "roaming"),
            ("LOCALAPPDATA", "local"),
            ("TEMP", "temp"),
            ("TMP", "temp"),
        ] {
            let dir = base.join(leaf);
            env.insert(key, dir.to_str().ok_or("PLATFORM_ENV_INVALID")?.to_owned());
        }
    }
    validate(&env, PROFILE)?;
    let system = &env["SYSTEMROOT"];
    env.insert("PATH", format!("{system}\\System32;{system}"));
    env.insert("DOTNET_ADD_GLOBAL_TOOLS_TO_PATH", "false".to_string());
    let mut result = Vec::new();
    for (key, value) in env {
        result.extend(wide(&format!("{key}={value}")).map_err(|_| "PLATFORM_ENV_INVALID")?);
    }
    result.push(0);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn system() -> String {
        std::env::var("SYSTEMROOT").unwrap()
    }

    fn sample() -> Vars {
        COMMON.iter().chain(PROFILE).map(|&(key, _)| (key, system())).collect()
    }

    fn strings(block: Vec<u16>) -> Vec<String> {
        assert!(block.ends_with(&[0, 0]));
        block.split(|&v| v == 0).filter(|s| !s.is_empty())
            .map(|s| String::from_utf16(s).unwrap()).collect()
    }

    #[test]
    fn rejects_minimal_environment_before_launch() {
        let minimal = collect(|k| (k == "SYSTEMROOT").then(system));
        assert_eq!(encode(minimal, None), Err("PLATFORM_ENV_WINDIR"));
        for &(key, code) in COMMON.iter().chain(PROFILE) {
            assert!(refused(code));
            let mut vars = sample();
            vars.remove(key);
            assert_eq!(encode(vars.clone(), None), Err(code));
            for bad in ["", "relative", r"C:relative", r"..\temp", "bad\nvalue"] {
                vars.insert(key, bad.into());
                assert_eq!(encode(vars.clone(), None), Err(code));
            }
        }
        assert!(!refused("PREPARE_UNKNOWN"));
        assert!(!refused("CHANGE_UNKNOWN"));
    }

    #[test]
    fn rejects_non_directory_and_mismatched_windows_folders() {
        let mut vars = sample();
        vars.insert("TEMP", std::env::current_exe().unwrap().to_str().unwrap().into());
        assert_eq!(encode(vars, None), Err("PLATFORM_ENV_TEMP"));
        let mut vars = sample();
        vars.insert("WINDIR", format!("{}\\System32", system()));
        assert_eq!(encode(vars, None), Err("PLATFORM_ENV_WINDIR"));
    }

    #[test]
    fn private_overrides_are_checked_after_substitution() {
        let base = std::env::temp_dir().join(format!("owner-env-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let vars = COMMON.iter().map(|&(key, _)| (key, system())).collect::<Vars>();
        common(&vars).unwrap();
        assert_eq!(encode(vars.clone(), None), Err("PLATFORM_ENV_APPDATA"));
        for (dir, code) in [("roaming", "PLATFORM_ENV_APPDATA"),
            ("local", "PLATFORM_ENV_LOCALAPPDATA"), ("temp", "PLATFORM_ENV_TEMP")] {
            assert_eq!(encode(vars.clone(), Some(&base)), Err(code));
            fs::create_dir(base.join(dir)).unwrap();
        }
        let block = strings(encode(vars, Some(&base)).unwrap());
        for (name, dir) in [("TEMP","temp"), ("TMP","temp"),
            ("APPDATA","roaming"), ("LOCALAPPDATA","local")] {
            assert!(block.contains(&format!("{name}={}", base.join(dir).display())));
        }
        for dir in ["temp", "local", "roaming"] {
            fs::remove_dir(base.join(dir)).unwrap();
        }
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn child_path_is_fixed_and_parent_environment_is_untouched() {
        let previous = std::env::var_os("PATH");
        let inputs = sample();
        let vars = collect(|key| Some(inputs.get(key).cloned().unwrap_or_else(|| {
            match key {
                "PATH" | "DOTNET_ADD_GLOBAL_TOOLS_TO_PATH" | "PYTHONPATH" => panic!("unexpected key"),
                _ => "example".into(),
            }
        })));
        let rows = strings(encode(vars, None).unwrap());
        let paths = rows.iter().filter(|s| s.starts_with("PATH=")).collect::<Vec<_>>();
        let win = system();
        assert_eq!(paths, [&format!("PATH={win}\\System32;{win}")]);
        assert!(rows.iter().any(|s| s == "DOTNET_ADD_GLOBAL_TOOLS_TO_PATH=false"));
        assert_eq!(std::env::var_os("PATH"), previous);
    }
}
