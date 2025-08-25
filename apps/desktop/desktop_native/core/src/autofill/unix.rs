use std::{collections::HashMap};

use anyhow::{anyhow, Result};
use log::debug;

pub async fn run_command(value: String) -> Result<String> {
    debug!("Trying to execute command: {value}");
    let request = parse_json(&value).map_err(|e| anyhow!(e))?;
    if let JsonValue::Object(items) = request {
        let namespace = items.get("namespace").and_then(|v| v.get_as_str().ok());
        if let Some("autofill") = namespace {
        } else {
            return Err(anyhow!("Invalid message received: {value}"));
        }

        let command = items.get("command").and_then(|v| v.get_as_str().ok());
        let response = match command {
            Some("status") => {
                debug!("Received a status");
                Ok(execute_status())
            }
            Some("sync") => {
                debug!("Received a sync command");
                let params = items.get("params").and_then(|v| v.get_as_object().ok()).ok_or_else(|| anyhow!("Missing or invalid \"params\" field"))?;
                execute_sync(params)
            }
            _ => Err(format!("Invalid message received: {value}")),
        };
        match response {
            Ok(value) => Ok(format!(r#"{{"type":"success","value":{value}}}"#)),
            Err(err) => Ok(format!(r#"{{"type":"error","error":{err}}}"#)),
        }
    }
    else {
        return Err(anyhow!("Expected an object"));
    }

}

fn execute_status() -> String {
    String::from(r#"{"support":{"fido2":true,"password":true,"incrementalUpdates":false},"state":{"enabled": true}}"#)
}

fn execute_sync(params: &HashMap<String, JsonValue>) -> Result<String, String> {
    let credentials = params.get("credentials")
        .and_then(|v| v.get_as_array().ok())
        .ok_or_else(|| "Missing or invalid parameter \"credentials\"".to_string())?;
    let mapped_credentials: Result<Vec<String>, String> = credentials.iter().map(|cred| {
        let cred = if let Ok(items) = cred.get_as_object() {
            items
         } else {
            return Err(format!("Expected object, got {cred:?}"));
        };
        let cred_type = cred.get("type").and_then(|v| v.get_as_str().ok()).ok_or_else(|| "Missing or invalid parameter \"type\"".to_string())?;
        if cred_type != "fido2" {
            return Err(format!("Unknown credential type: {cred_type}"));
        }
        let cipher_id = cred.get("cipherId").and_then(|v| v.get_as_str().ok()).ok_or_else(|| "Missing or invalid parameter \"cipherId\"".to_string())?;
        let rp_id = cred.get("rpId").and_then(|v| v.get_as_str().ok()).ok_or_else(|| "Missing or invalid parameter \"rpId\"".to_string())?;
        let user_name = cred.get("userName").and_then(|v| v.get_as_str().ok()).ok_or_else(|| "Missing or invalid parameter \"userName\"".to_string())?;
        let credential_id = cred.get("credentialId").and_then(|v| v.get_as_str().ok()).ok_or_else(|| "Missing or invalid parameter \"credentialId\"".to_string())?;
        let user_handle = match cred.get("userHandle") {
            None => "".to_string(),
            Some(v) => v.get_as_str().map_err(|_| "Invalid parameter \"userHandle\"".to_string())?.to_string(),
        };
        Ok(format!("external_id={cipher_id}&rp_id={rp_id}&username={user_name}&credential_id={credential_id}&user_handle={user_handle}"))
    }).collect();
    let mapped_credentials = mapped_credentials?;
    let payload = &mapped_credentials.join("\n");
    std::fs::write("/tmp/bitwarden-creds", payload).map_err(|err| format!("Failed to write to credential store: {err}"))?;
    Ok(String::from(format!(r#"{{"added":{}}}"#, mapped_credentials.len())))
}

#[derive(Debug)]
enum JsonValue {
    String(String),
    Object(HashMap<String, JsonValue>),
    Array(Vec<JsonValue>),
    Boolean(bool),
    Null,
}

impl JsonValue {
    fn get_as_str(&self) -> Result<&str, String> {
        if let JsonValue::String(ref s) = self {
            Ok(s)
        } else {
            Err(format!("Expected a string, got a {self:?}"))
        }
    }

    fn get_as_object(&self) -> Result<&HashMap<String, JsonValue>, String> {
        if let JsonValue::Object(ref items) = self {
            Ok(items)
        } else {
            Err(format!("Expected a string, got a {self:?}"))
        }
    }

    fn get_as_array(&self) -> Result<&[JsonValue], String> {
        if let JsonValue::Array(ref items) = self {
            Ok(items)
        } else {
            Err(format!("Expected a string, got a {self:?}"))
        }
    }
}

// Cheapo JSON parsing
// not handling escapes, floats, etc.
fn parse_json(json: &str) -> Result<JsonValue, String> {
    parse_json_inner(json, 0, 0).map(|(_, v)| v)
}

fn parse_json_inner(json: &str, mut pos: usize, stack_level: usize) -> Result<(usize, JsonValue), String> {
    if stack_level >= 8 {
        return Err("Surpassed maximum JSON depth".to_string());
    }
    if pos >= json.len() {
        return Err("Invalid position given".to_string());
    }
    pos += json[pos..].find(|c: char| !c.is_ascii_whitespace()).ok_or_else(|| format!("Unexpected end of JSON data at {pos}"))?;
    let c = json.chars().nth(pos).unwrap();
    match c {
        '"' => {
            let start = pos + 1;
            let end = start + json[start..].find('"').ok_or_else(|| format!("Unmatched '\"' character starting at {pos}"))?;
            return Ok((end + 1, JsonValue::String(String::from(&json[start..end]))))
        },
        'n' => {
            let start = pos;
            let end = pos + 4;
            if &json[start..end] == "null" {
                return Ok((end + 1, JsonValue::Null));
            }
            else {
                return Err(format!("Unexpected characters starting at {pos}"));
            }
        },
        't' => {
            let start = pos;
            let end = pos + 4;
            if &json[start..end] == "true" {
                return Ok((end + 1, JsonValue::Boolean(true)));
            }
            else {
                return Err(format!("Unexpected characters starting at {pos}"));
            }
        },
        'f' => {
            let start = pos;
            let end = pos + 5;
            if &json[start..end] == "false" {
                return Ok((end + 1, JsonValue::Boolean(false)));
            }
            else {
                return Err(format!("Unexpected characters starting at {pos}"));
            }
        },
        '{' => {
            let mut items = HashMap::new();
            let mut val_pos = pos + 1;
            while val_pos < json.len() {
                if let Some('}') = json.chars().nth(val_pos) {
                    return Ok((val_pos + 1, JsonValue::Object(items)));
                }
                let (p, key) = parse_json_inner(json, val_pos, stack_level + 1)?;
                let key = if let JsonValue::String(s) = key {
                    s
                } else {
                    return Err(format!("only string values supported"));
                };
                let inner_sep = p + (&json[p..].find(':').ok_or_else(|| format!("Expected separator character ':'"))?);
                let val_start = inner_sep + 1;
                let (val_end, value)  = parse_json_inner(json, val_start, stack_level + 1)?;
                items.insert(key, value);
                let outer_sep = val_end + (&json[val_end..].find(|c: char| !c.is_ascii_whitespace()).ok_or_else(|| format!("Unexpected end of object at {val_pos}, expected ','"))?);
                let outer_sep_c = json.chars().nth(outer_sep).unwrap() ;
                match outer_sep_c {
                    ',' => {
                        val_pos = outer_sep + 1;
                        continue
                    },
                    '}' => {
                        return Ok((outer_sep + 1, JsonValue::Object(items)));
                    },
                    _ => {
                        return Err(format!("Expected ',' or '}}', got {outer_sep_c}"));
                    }
                }
            }
            return Err(format!("Unexpected end of JSON data at {val_pos}, expected '}}'"));
        },
        '[' => {
            let mut items = Vec::new();
            let mut val_pos = pos + 1;
            while val_pos < json.len() {
                if let Some(']') = json.chars().nth(val_pos) {
                    return Ok((val_pos + 1, JsonValue::Array(items)));
                }
                let (val_end, value)  = parse_json_inner(json, val_pos, stack_level + 1)?;
                items.push(value);
                let outer_sep = val_end + (&json[val_end..].find(|c: char| !c.is_ascii_whitespace()).ok_or_else(|| format!("Unexpected end of object at {val_pos}, expected ','"))?);
                let outer_sep_c = json.chars().nth(outer_sep).unwrap() ;
                match outer_sep_c {
                    ',' => {
                        val_pos = outer_sep + 1;
                        continue
                    },
                    ']' => {
                        return Ok((outer_sep + 1, JsonValue::Array(items)));
                    },
                    _ => {
                        return Err(format!("Expected ',' or ']', got {outer_sep_c}"));
                    }
                }
            }
            return Err(format!("Unexpected end of JSON data at {val_pos}, expected ']'"));
        },
        _ => Err(format!("Unexpected character at {pos}: {c}"))
    }
}

#[cfg(test)]
mod test {
    use super::{JsonValue, parse_json};
    #[test]
    fn test_json() {
        let json = r#"{"namespace":"autofill","command":"status"}"#;
        let value = parse_json(json).unwrap();
        if let JsonValue::Object(items) = value {
            assert!(matches!(items.get("namespace"), Some(JsonValue::String(ref s)) if s == "autofill"));
            assert!(matches!(items.get("command"), Some(JsonValue::String(ref s)) if s == "status"));
        } else {
            panic!("Expected JSON object, got: {value:?}");
        }
    }

    #[test]
    fn test_parse_sync() {
       let json = r#"{"namespace":"autofill","command":"sync","params":{"credentials":[]}}"#;
        let value = parse_json(json).unwrap();
        if let JsonValue::Object(items) = value {
            assert_eq!("autofill", items.get("namespace").unwrap().get_as_str().unwrap());
            assert_eq!("sync", items.get("command").unwrap().get_as_str().unwrap());
            let params = items.get("params").unwrap().get_as_object().unwrap();
            let credentials = params.get("credentials").unwrap().get_as_array().unwrap();
            assert!(credentials.is_empty());
        } else {
            panic!("Expected JSON object, got: {value:?}");
        }
    }
}
