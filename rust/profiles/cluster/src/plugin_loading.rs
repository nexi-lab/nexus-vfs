use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use kernel::kernel::{Kernel, PluginGrpcEndpoint};
use transport::auth::AuthProvider;
use transport::grpc::{DataPlaneReady, ForeignCaVerifierSlot};
use transport::grpc_plugin_access::{AuthenticatedPlugin, PluginGrpcPolicy, RuntimeScopedPlugin};
use transport::grpc_search_access::{SearchGrpcPolicy, SERVICE_NAME};
use transport::runtime_scope::RuntimeScope;
use transport::vault_use::SECRETS_SERVICE;

/// Load the deployment's signed plugins into the selected durable kernel.
pub(super) fn load(kernel: &Arc<Kernel>, directory: Option<&Path>) -> Result<()> {
    let Some(directory) = directory else {
        return Ok(());
    };
    let names = kernel.load_plugin_dir(directory).map_err(|error| {
        anyhow::anyhow!("--plugin-dir {} load failed: {error}", directory.display())
    })?;
    if !names.is_empty() {
        tracing::info!(
            count = names.len(),
            names = ?names,
            dir = %directory.display(),
            "plugins loaded from --plugin-dir",
        );
    }
    Ok(())
}

/// The services of the Vault. A plugin that serves either one holds the owner's
/// secrets, which a user runtime releases only through a granted operation.
const SECRET_SERVICES: [&str; 2] = [
    SECRETS_SERVICE,
    "nexus.password_vault.v1.PasswordVaultService",
];

/// The names the loaded plugins holding secrets are dispatched by.
pub(super) fn secret_plugins(kernel: &Kernel) -> Vec<String> {
    kernel
        .plugin_grpc_endpoints()
        .into_iter()
        .filter(|endpoint| SECRET_SERVICES.contains(&endpoint.service_name.as_str()))
        .map(|endpoint| endpoint.plugin_name)
        .collect()
}

/// The loaded Vault's secrets endpoint, through which a user runtime reads the
/// secret of an operation it performs.
pub(super) fn vault_secrets(kernel: &Kernel) -> Option<PluginGrpcEndpoint> {
    kernel
        .plugin_grpc_endpoints()
        .into_iter()
        .find(|endpoint| endpoint.service_name == SECRETS_SERVICE)
}

/// Register each signed plugin with its service policy and the endpoint's scope.
pub(super) fn routes(
    routes: tonic::service::Routes,
    kernel: &Arc<Kernel>,
    auth: &Arc<dyn AuthProvider>,
    verifier: ForeignCaVerifierSlot,
    ready: Arc<DataPlaneReady>,
    scope: Option<Arc<RuntimeScope>>,
) -> tonic::service::Routes {
    transport::grpc_plugin_proxy::extend_routes_with_plugin_endpoints(
        routes,
        kernel.plugin_grpc_endpoints(),
        verifier,
        ready,
        |endpoint| {
            if endpoint.service_name == SERVICE_NAME {
                let policy = SearchGrpcPolicy::new(Arc::clone(kernel), Arc::clone(auth));
                return Arc::new(match &scope {
                    Some(scope) => policy.with_runtime_scope(Arc::clone(scope)),
                    None => policy,
                }) as Arc<dyn PluginGrpcPolicy>;
            }
            let policy: Arc<dyn PluginGrpcPolicy> =
                Arc::new(AuthenticatedPlugin::new(Arc::clone(auth)));
            match &scope {
                Some(scope) => Arc::new(RuntimeScopedPlugin::new(
                    policy,
                    Arc::clone(auth),
                    Arc::clone(scope),
                    endpoint.plugin_name.clone(),
                )),
                None => policy,
            }
        },
    )
}
