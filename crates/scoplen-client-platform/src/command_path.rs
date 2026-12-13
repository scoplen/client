// SPDX-License-Identifier: Apache-2.0

//! Current-user PATH registration for the NSIS installer. Never copy the
//! process PATH into the registry: that would also copy machine settings.

use std::io;
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, REG_EXPAND_SZ, REG_SZ},
    types::{FromRegValue, ToRegValue},
};

/// Register or remove only the directory of the currently executing CLI.
pub fn register(install: bool) -> io::Result<()> {
    let executable = std::env::current_exe()?;
    let directory = executable
        .parent()
        .and_then(|path| path.to_str())
        .filter(|s| !s.is_empty() && !s.contains([';', '%', '"']))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let user = RegKey::predef(HKEY_CURRENT_USER);
    let (environment, _) = user.create_subkey("Environment")?;
    let (owners, _) = user.create_subkey(r"Software\Scoplen\CliPaths")?;
    update(&environment, &owners, directory, install)
}

fn update(environment: &RegKey, owners: &RegKey, directory: &str, install: bool) -> io::Result<()> {
    let owned = match owners.get_value::<u32, _>(directory) {
        Ok(value) => Some(value),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if !install && owned.is_none() {
        return Ok(());
    }
    let existing = match environment.get_raw_value("Path") {
        Ok(value) if matches!(value.vtype, REG_SZ | REG_EXPAND_SZ) => Some(value),
        Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let path = existing.as_ref().map(String::from_reg_value).transpose()?.unwrap_or_default();
    if path.contains('\0') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut entries: Vec<_> = if path.is_empty() { vec![] } else { path.split(';').collect() };
    if install {
        if entries.iter().any(|v| {
            v.trim().trim_matches('"').trim_end_matches('\\').eq_ignore_ascii_case(directory)
        }) {
            return Ok(());
        }
        entries.push(directory);
    } else if let Some(index) = entries.iter().rposition(|v| *v == directory) {
        entries.remove(index);
    } else {
        return owners.delete_value(directory);
    }
    let next = entries.join(";");
    if next.encode_utf16().count() >= 32767 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Re-read before writing so an edit made while installing isn't silently lost.
    let current = match environment.get_raw_value("Path") {
        Ok(value) => Some(value),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if current != existing {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    if !install && next.is_empty() && owned == Some(0) {
        environment.delete_value("Path")?;
    } else {
        let mut value = next.to_reg_value();
        value.vtype = existing.as_ref().map_or(REG_EXPAND_SZ, |previous| previous.vtype.clone());
        environment.set_raw_value("Path", &value)?;
    }
    if install {
        owners.set_value(directory, &u32::from(existing.is_some()))
    } else {
        owners.delete_value(directory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_preserves_long_expandable_paths_and_foreign_entries() {
        let user = RegKey::predef(HKEY_CURRENT_USER);
        let name = format!(r"Software\Scoplen\Test-{}", uuid::Uuid::now_v7());
        let (key, _) = user.create_subkey(&name).unwrap();
        let (owners, _) = key.create_subkey("Owners").unwrap();
        let dir = r"C:\Program Files\Scoplen";
        let base = format!(r"%USERPROFILE%\Tools;{};", r"C:\Tools;".repeat(200));
        let mut original = base.to_reg_value();
        original.vtype = REG_EXPAND_SZ;
        key.set_raw_value("Path", &original).unwrap();
        for _ in 0..2 {
            update(&key, &owners, dir, true).unwrap();
        }
        assert_eq!(key.get_value::<String, _>("Path").unwrap(), format!("{base};{dir}"));
        update(&key, &owners, dir, false).unwrap();
        assert_eq!(key.get_raw_value("Path").unwrap(), original);
        key.set_value("Path", &format!("{dir}\\;Other")).unwrap();
        update(&key, &owners, dir, true).unwrap();
        update(&key, &owners, dir, false).unwrap();
        assert_eq!(key.get_value::<String, _>("Path").unwrap(), format!("{dir}\\;Other"));
        key.delete_value("Path").unwrap();
        update(&key, &owners, dir, true).unwrap();
        update(&key, &owners, dir, false).unwrap();
        assert_eq!(key.get_raw_value("Path").unwrap_err().kind(), io::ErrorKind::NotFound);
        user.delete_subkey_all(name).unwrap();
    }
}
