//! K1/K2 spike surface: can a user-mode WFP filter express "block everything
//! leaving the physical NICs except our own engine"?
//!
//! Measured so far (see spec §11):
//!   * `FWPM_CONDITION_IP_LOCAL_INTERFACE` at ALE_AUTH_CONNECT_V4 is precise.
//!   * Our computed `ALE_APP_ID` blob matches the kernel (a BLOCK on it stops us).
//!   * A conditional PERMIT does not outrank a BLOCK in the universal sublayer.
//! The remaining experiment is the standard WFP answer: put the PERMIT into our
//! own higher-weight sublayer, so it is evaluated before the universal BLOCK.

#[cfg(windows)]
mod imp {
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

    /// Our sublayer. Sublayers are ordered by weight, so this one runs before
    /// FWPM_SUBLAYER_UNIVERSAL and its PERMIT terminates first.
    const SUBLAYER_KEY: GUID = GUID::from_u128(0x5a17_9f00_1e4d_4f25_9a11_7c0d_2b3e_6f01);
    const SUBLAYER_WEIGHT: u16 = 0x8000;

    pub struct FilterGuard {
        engine: HANDLE,
        ids: Vec<u64>,
    }

    impl FilterGuard {
        pub fn ids(&self) -> Vec<u64> {
            self.ids.clone()
        }
    }

    impl Drop for FilterGuard {
        fn drop(&mut self) {
            unsafe {
                for id in self.ids.drain(..) {
                    FwpmFilterDeleteById0(self.engine, id);
                }
                FwpmEngineClose0(self.engine);
            }
        }
    }

    /// ALE matches app ids computed from the image, so resolve through a handle.
    /// NT device paths are rejected by FwpmGetAppIdFromFileName0; keep the
    /// verbatim DOS form.
    pub fn normalized_app_path(path: &str) -> Option<String> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_DOS,
        };

        unsafe {
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut buf = [0u16; 1024];
            let n = GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            );
            CloseHandle(handle);
            if n == 0 {
                return None;
            }
            Some(String::from_utf16_lossy(&buf[..n as usize]))
        }
    }

    fn open_engine() -> Result<HANDLE, u32> {
        unsafe {
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.txnWaitTimeoutInMSec = 5000;
            let mut engine: HANDLE = std::ptr::null_mut();
            let rc = FwpmEngineOpen0(std::ptr::null(), 10, std::ptr::null(), &session, &mut engine);
            if rc != 0 {
                return Err(rc);
            }
            Ok(engine)
        }
    }

    fn ensure_sublayer(engine: HANDLE) -> Result<(), u32> {
        unsafe {
            let mut name: Vec<u16> = "SmartVPN allow\0".encode_utf16().collect();
            let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
            sublayer.subLayerKey = SUBLAYER_KEY;
            sublayer.displayData.name = name.as_mut_ptr();
            sublayer.weight = SUBLAYER_WEIGHT;
            let rc = FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut());
            // ERROR_ALREADY_EXISTS (183) means a previous dynamic session left it.
            if rc == 0 || rc == 183 {
                Ok(())
            } else {
                Err(rc)
            }
        }
    }

    /// Block `remote:port` for everyone except the permit target, then report
    /// both filter ids. `app` is the permit target (app-id); `None` means an
    /// unconditional permit, which is the control case.
    pub fn probe_exemption(
        app: Option<&str>,
        local_port: Option<u16>,
        remote: [u8; 4],
        port: u16,
    ) -> Result<FilterGuard, u32> {
        unsafe {
            let engine = open_engine()?;
            if let Err(rc) = ensure_sublayer(engine) {
                FwpmEngineClose0(engine);
                return Err(rc);
            }

            let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            if let Some(path) = app {
                let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
                let rc = FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut app_id);
                if rc != 0 {
                    FwpmEngineClose0(engine);
                    return Err(rc);
                }
            }

            let mut permit_name: Vec<u16> = "SmartVPN permit engine\0".encode_utf16().collect();
            let mut block_name: Vec<u16> = "SmartVPN block all\0".encode_utf16().collect();

            let mut local_port_val: u16 = local_port.unwrap_or(0);

            let mut permit_conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
            if local_port.is_some() {
                permit_conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint16: local_port_val,
                        },
                    },
                });
            } else if !app_id.is_null() {
                permit_conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                    },
                });
            }

            let mut remote_addr: u32 = u32::from_be_bytes(remote);
            let mut remote_port: u16 = port;
            let mut block_conds = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: remote_addr,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint16: remote_port,
                        },
                    },
                },
            ];

            let mut permit_weight = FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 10 },
            };
            let mut block_weight = FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 5 },
            };

            let mut permit: FWPM_FILTER0 = std::mem::zeroed();
            permit.displayData.name = permit_name.as_mut_ptr();
            permit.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            permit.subLayerKey = SUBLAYER_KEY;
            permit.weight = permit_weight;
            permit.numFilterConditions = permit_conds.len() as u32;
            permit.filterCondition = permit_conds.as_mut_ptr();
            permit.action = FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                Anonymous: std::mem::zeroed(),
            };

            let mut block: FWPM_FILTER0 = std::mem::zeroed();
            block.displayData.name = block_name.as_mut_ptr();
            block.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            block.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            block.weight = block_weight;
            block.numFilterConditions = block_conds.len() as u32;
            block.filterCondition = block_conds.as_mut_ptr();
            block.action = FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: std::mem::zeroed(),
            };

            let mut permit_id: u64 = 0;
            let rc = FwpmFilterAdd0(engine, &permit, std::ptr::null_mut(), &mut permit_id);
            if rc != 0 {
                FwpmEngineClose0(engine);
                return Err(rc);
            }

            let mut block_id: u64 = 0;
            let rc = FwpmFilterAdd0(engine, &block, std::ptr::null_mut(), &mut block_id);
            if rc != 0 {
                FwpmFilterDeleteById0(engine, permit_id);
                FwpmEngineClose0(engine);
                return Err(rc);
            }

            Ok(FilterGuard {
                engine,
                ids: vec![permit_id, block_id],
            })
        }
    }

    /// Discriminator: a BLOCK on our own app id only stops us if the blob is
    /// correct. Used to prove identity separately from precedence.
    pub fn probe_appid_block(app_path: &str, remote: [u8; 4], port: u16) -> Result<FilterGuard, u32> {
        unsafe {
            let engine = open_engine()?;

            let wide: Vec<u16> = app_path.encode_utf16().chain(std::iter::once(0)).collect();
            let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            let rc = FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut app_id);
            if rc != 0 {
                FwpmEngineClose0(engine);
                return Err(rc);
            }

            let mut name: Vec<u16> = "SmartVPN appid block\0".encode_utf16().collect();
            let mut remote_addr: u32 = u32::from_be_bytes(remote);
            let mut remote_port: u16 = port;
            let mut conds = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: remote_addr,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint16: remote_port,
                        },
                    },
                },
            ];

            let mut filter: FWPM_FILTER0 = std::mem::zeroed();
            filter.displayData.name = name.as_mut_ptr();
            filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            filter.weight = FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 9 },
            };
            filter.numFilterConditions = conds.len() as u32;
            filter.filterCondition = conds.as_mut_ptr();
            filter.action = FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: std::mem::zeroed(),
            };

            let mut id: u64 = 0;
            let rc = FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut id);
            if rc != 0 {
                FwpmEngineClose0(engine);
                return Err(rc);
            }
            Ok(FilterGuard {
                engine,
                ids: vec![id],
            })
        }
    }

    /// Blocks outbound TCP connects to `remote_port` whose local interface is
    /// `tun_luid`. Kept as the interface-condition exhibit.
    pub fn block_on_interface(tun_luid: u64, remote_port: u16) -> Result<FilterGuard, u32> {
        unsafe {
            let engine = open_engine()?;

            let mut luid_val: u64 = tun_luid;
            let mut port_val: u16 = remote_port;
            let mut conds = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint64: &mut luid_val,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port_val },
                    },
                },
            ];

            let mut name: Vec<u16> = "SmartVPN interface block\0".encode_utf16().collect();
            let mut filter: FWPM_FILTER0 = std::mem::zeroed();
            filter.displayData.name = name.as_mut_ptr();
            filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            filter.weight = FWP_VALUE0 {
                r#type: FWP_EMPTY,
                Anonymous: std::mem::zeroed(),
            };
            filter.numFilterConditions = conds.len() as u32;
            filter.filterCondition = conds.as_mut_ptr();
            filter.action = FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: std::mem::zeroed(),
            };

            let mut id: u64 = 0;
            let rc = FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut id);
            if rc != 0 {
                FwpmEngineClose0(engine);
                return Err(rc);
            }
            Ok(FilterGuard {
                engine,
                ids: vec![id],
            })
        }
    }

    /// The cheapest fail-closed shape: one BLOCK whose app-id condition is
    /// negated, so "everything except our engine" is blocked without needing a
    /// PERMIT to outrank anything. Fails fast if WFP rejects NOT_EQUAL on blobs.
    pub fn block_not_engine(
        app_path: &str,
        remote: [u8; 4],
        port: u16,
    ) -> Result<FilterGuard, u32> {
        unsafe {
            let engine = open_engine()?;

            let wide: Vec<u16> = app_path.encode_utf16().chain(std::iter::once(0)).collect();
            let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            let rc = FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut app_id);
            if rc != 0 {
                FwpmEngineClose0(engine);
                return Err(rc);
            }

            let mut name: Vec<u16> = "SmartVPN block but engine\0".encode_utf16().collect();
            let mut remote_addr: u32 = u32::from_be_bytes(remote);
            let mut remote_port: u16 = port;
            let mut conds = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_NOT_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: remote_addr,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint16: remote_port,
                        },
                    },
                },
            ];

            let mut filter: FWPM_FILTER0 = std::mem::zeroed();
            filter.displayData.name = name.as_mut_ptr();
            filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            filter.weight = FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 9 },
            };
            filter.numFilterConditions = conds.len() as u32;
            filter.filterCondition = conds.as_mut_ptr();
            filter.action = FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: std::mem::zeroed(),
            };

            let mut id: u64 = 0;
            let rc = FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut id);
            if rc != 0 {
                FwpmEngineClose0(engine);
                return Err(rc);
            }
            Ok(FilterGuard {
                engine,
                ids: vec![id],
            })
        }
    }
}

#[cfg(windows)]
pub use imp::{
    block_not_engine, block_on_interface, normalized_app_path, probe_appid_block,
    probe_exemption, FilterGuard,
};

#[cfg(not(windows))]
pub struct FilterGuard;

#[cfg(not(windows))]
pub fn normalized_app_path(_path: &str) -> Option<String> {
    None
}

#[cfg(not(windows))]
pub fn block_on_interface(_tun_luid: u64, _remote_port: u16) -> Result<FilterGuard, u32> {
    Ok(FilterGuard)
}

#[cfg(not(windows))]
pub fn probe_exemption(
    _app: Option<&str>,
    _local_port: Option<u16>,
    _remote: [u8; 4],
    _port: u16,
) -> Result<FilterGuard, u32> {
    Ok(FilterGuard)
}

#[cfg(not(windows))]
pub fn block_not_engine(
    _app_path: &str,
    _remote: [u8; 4],
    _port: u16,
) -> Result<FilterGuard, u32> {
    Ok(FilterGuard)
}

#[cfg(not(windows))]
pub fn probe_appid_block(
    _app_path: &str,
    _remote: [u8; 4],
    _port: u16,
) -> Result<FilterGuard, u32> {
    Ok(FilterGuard)
}
