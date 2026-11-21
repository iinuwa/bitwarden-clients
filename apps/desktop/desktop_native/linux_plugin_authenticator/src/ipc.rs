use std::{
    collections::HashMap,
    iter::Peekable,
    sync::{
        mpsc::{Receiver, TryRecvError},
        Arc, Mutex,
    },
    time::Duration,
};

use ashpd::desktop::open_uri;
use autofill_provider::{
    AutofillProviderClient, ConnectionStatus, LockStatusResponse, PasskeyAssertionRequest,
    PasskeyRegistrationRequest, PreparePasskeyAssertionCallback,
    PreparePasskeyRegistrationCallback, TimedCallback, WindowHandleQueryResponse,
};
use serde::Deserialize;
use zbus::{
    blocking::Connection,
    proxy,
    zvariant::{DeserializeDict, OwnedObjectPath, OwnedValue, SerializeDict, Type, Value},
};

/// Abstraction over an active IPC connection to the desktop app.
///
/// All methods mirror the corresponding methods on [`AutofillProviderClient`].
/// The blocking variants of `get_lock_status` and `get_window_handle` embed the
/// `TimedCallback` polling that would otherwise be done at each call site,
/// keeping the callback trait types internal to this module.
pub(crate) trait IpcClient: Send + Sync {
    fn get_connection_status(&self) -> ConnectionStatus;

    /// Request the desktop client's lock status, blocking until a response
    /// arrives or `timeout` elapses.
    fn get_lock_status(&self, timeout: Duration) -> Result<LockStatusResponse, String>;

    /// Request the desktop client's native window handle, blocking until a
    /// response arrives or `timeout` elapses.
    fn get_window_handle(&self, timeout: Duration) -> Result<WindowHandleQueryResponse, String>;

    /// Request that the provider sync its credentials to the OS autofill store.
    fn send_native_status(&self, key: String, value: String);

    /// Cancel an ongoing request.
    fn cancel_request(&self, context: String);

    fn prepare_passkey_registration(
        &self,
        request: PasskeyRegistrationRequest,
        callback: Arc<dyn PreparePasskeyRegistrationCallback>,
    );

    fn prepare_passkey_assertion(
        &self,
        request: PasskeyAssertionRequest,
        callback: Arc<dyn PreparePasskeyAssertionCallback>,
    );
}

/// Newtype wrapper around [`AutofillProviderClient`] that implements
/// [`IpcClient`].  Using a newtype avoids method-name collisions between the
/// inherent methods on `AutofillProviderClient` (which take callback objects)
/// and the blocking trait methods defined above.
pub(crate) struct RealIpcClient(pub(crate) AutofillProviderClient);

impl IpcClient for RealIpcClient {
    fn get_connection_status(&self) -> ConnectionStatus {
        self.0.get_connection_status()
    }

    fn get_lock_status(&self, timeout: Duration) -> Result<LockStatusResponse, String> {
        let callback = Arc::new(TimedCallback::new());
        self.0.get_lock_status(callback.clone());
        match callback.wait_for_response(timeout, None) {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(err)) => Err(format!("GetLockStatus() call failed: {err}")),
            Err(_) => Err("GetLockStatus() call timed out".to_string()),
        }
    }

    fn get_window_handle(&self, timeout: Duration) -> Result<WindowHandleQueryResponse, String> {
        let callback = Arc::new(TimedCallback::new());
        self.0.get_window_handle(callback.clone());
        callback
            .wait_for_response(timeout, None)
            .map_err(|err| format!("Callback failed waiting for a window handle: {err}"))?
            .map_err(|err| format!("Failed to get window details: {err}"))
    }

    fn send_native_status(&self, key: String, value: String) {
        self.0.send_native_status(key, value)
    }

    fn cancel_request(&self, context: String) {
        self.0.cancel_request(context)
    }

    fn prepare_passkey_registration(
        &self,
        request: PasskeyRegistrationRequest,
        callback: Arc<dyn PreparePasskeyRegistrationCallback>,
    ) {
        self.0.prepare_passkey_registration(request, callback)
    }

    fn prepare_passkey_assertion(
        &self,
        request: PasskeyAssertionRequest,
        callback: Arc<dyn PreparePasskeyAssertionCallback>,
    ) {
        self.0.prepare_passkey_assertion(request, callback)
    }
}

/// Factory + I/O operations that `BitwardenPluginAuthenticator` needs when
/// (re-)connecting to the desktop app.  Separating these from [`IpcClient`]
/// lets tests inject a no-op connector that never touches real IPC or Windows
/// APIs.
pub(crate) trait IpcConnector: Send + Sync + 'static {
    type Client: IpcClient + 'static;

    /// Whether the IPC server socket is currently available for connection.
    fn is_available(&self) -> bool;

    /// Open a new connection and return the client.
    fn connect(&self) -> Self::Client;

    /// Launch the Bitwarden desktop app via its custom URI scheme so it can
    /// open the IPC socket.
    fn launch_desktop_app(&self) -> Result<AppLaunchStatus, ()>;

    /// Sleep the calling thread.  Tests override this to be a no-op so
    /// polling loops run instantly.
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// Production [`IpcConnector`] that delegates to the real Windows APIs and
/// `AutofillProviderClient`.
pub(crate) struct RealIpcConnector {
    connection: Connection,
    launcher: Arc<Mutex<Option<AppLauncher>>>,
}

impl IpcConnector for RealIpcConnector {
    type Client = RealIpcClient;

    fn is_available(&self) -> bool {
        AutofillProviderClient::is_available()
    }

    fn connect(&self) -> RealIpcClient {
        RealIpcClient(AutofillProviderClient::connect())
    }

    fn launch_desktop_app(&self) -> Result<AppLaunchStatus, ()> {
        let mut guard = self.launcher.lock().expect("not poisoned");
        if let Some(launcher) = guard.as_mut() {
            match (*launcher).poll() {
                Ok(AppLaunchStatus::Pending) => {}
                _ => {
                    // Request satisfied, disarm.
                    *guard = None;
                }
            }
            return Ok(launcher.status);
        } else {
            let launcher = AppLauncher::open_app(self.connection.clone())
                .map_err(|err| tracing::error!(%err, "Failed to launch app"))?;

            let status = launcher.status;
            *guard = Some(launcher);
            return Ok(status);
        }
    }
}

#[derive(Debug, Type, Deserialize)]
enum PortalResponseCode {
    Success = 0,
    Cancelled = 1,
    Other = 2,
}

#[proxy(
    default_service = "org.freedesktop.portal.desktop",
    interface = "org.freedesktop.portal.desktop.Request",
    gen_async = false
)]
trait PortalRequest {
    fn close(&self) -> zbus::fdo::Result<()> {}

    #[zbus(signal)]
    fn response(&self, response: PortalResponseCode, results: HashMap<String, OwnedValue>);
}

#[derive(Type, SerializeDict)]
struct OpenUriOptions {
    handle_token: Option<String>,
    writable: Option<bool>,
    ask: Option<bool>,
    activation_token: Option<String>,
}

#[proxy(
    default_service = "org.freedesktop.portal.desktop",
    default_path = "/org/freedesktop/portal/desktop",
    interface = "org.freedesktop.portal.desktop.OpenURI",
    gen_async = false
)]
trait OpenUriPortal {
    #[zbus(name = "OpenURI")]
    fn open_uri(
        &self,
        parent_window: &str,
        uri: &str,
        options: OpenUriOptions,
    ) -> Result<OwnedObjectPath, zbus::fdo::Error> {
    }
}

#[derive(Clone, Copy)]
enum AppLaunchStatus {
    Pending,
    Completed,
    Failed,
    Cancelled,
}
struct AppLauncher {
    conn: Connection,
    // task: Arc<Mutex<()>>,
    rx: Receiver<Response>,
    status: AppLaunchStatus,
}

impl AppLauncher {
    fn open_app(conn: Connection) -> zbus::fdo::Result<Self> {
        let proxy = OpenUriPortalProxy::new(&conn)?;
        let handle_token = "12345";
        let options = OpenUriOptions {
            handle_token: Some(handle_token.to_string()),
            writable: None,
            ask: Some(false),
            activation_token: None,
        };
        let unique_name = conn.unique_name().unwrap();
        let sender = unique_name.to_string()[1..].replace(".", "_");
        let request_path = format!("/org/freedesktop/portal/desktop/{sender}/{handle_token}");
        let request = PortalRequestProxy::new(&conn, request_path)?;
        let mut stream = request.receive_response()?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while let Some(e) = stream.next() {
                if tx.send(e).is_err() {
                    break;
                }
            }
        });
        _ = proxy.open_uri("", "bitwarden://webauthn", options)?;
        Ok(Self {
            conn,
            rx,
            status: AppLaunchStatus::Pending,
        })
    }

    fn poll(&mut self) -> zbus::fdo::Result<AppLaunchStatus> {
        let AppLaunchStatus::Pending = self.status else {
            return Ok(self.status);
        };

        match self.rx.try_recv() {
            Ok(response) => match response.args()?.response {
                PortalResponseCode::Success => {
                    self.status = AppLaunchStatus::Completed;
                }
                PortalResponseCode::Cancelled => {
                    self.status = AppLaunchStatus::Cancelled;
                }
                PortalResponseCode::Other => {
                    self.status = AppLaunchStatus::Failed;
                }
            },
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.status = AppLaunchStatus::Cancelled;
            }
        };
        Ok(self.status)
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use autofill_provider::BitwardenError;

    use super::*;

    /// Answers every registration and assertion request with `error`.
    pub(crate) struct FailingIpcClient {
        pub(crate) error: fn() -> BitwardenError,
    }

    impl IpcClient for FailingIpcClient {
        fn get_connection_status(&self) -> ConnectionStatus {
            ConnectionStatus::Connected
        }

        fn get_lock_status(&self, _timeout: Duration) -> Result<LockStatusResponse, String> {
            unimplemented!("not needed in these tests")
        }

        fn get_window_handle(
            &self,
            _timeout: Duration,
        ) -> Result<WindowHandleQueryResponse, String> {
            unimplemented!("not needed in these tests")
        }

        fn send_native_status(&self, _key: String, _value: String) {}

        fn cancel_request(&self, _context: String) {}

        fn prepare_passkey_registration(
            &self,
            _request: PasskeyRegistrationRequest,
            callback: Arc<dyn PreparePasskeyRegistrationCallback>,
        ) {
            callback.on_error((self.error)());
        }

        fn prepare_passkey_assertion(
            &self,
            _request: PasskeyAssertionRequest,
            callback: Arc<dyn PreparePasskeyAssertionCallback>,
        ) {
            callback.on_error((self.error)());
        }
    }
}
