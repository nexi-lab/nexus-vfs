//! Resolve ordinary metadata requests against the installations owning external files.
use super::{observation_error, unavailable};
use crate::grpc::{run_blocking, stat_response, AuthedRequest, VfsServiceImpl};
use kernel::abc::meta_store::{FileMetadata, NativeReadSources, DT_DIR};
use kernel::kernel::vfs_proto::StatResponse;
use kernel::kernel::{KernelError, OperationContext, PreparedStat};
use tonic::Request;

impl VfsServiceImpl {
    pub(crate) async fn shared_stats<T: AuthedRequest>(
        &self,
        req: &Request<T>,
        paths: &[String],
        ctx: &OperationContext,
    ) -> Result<Vec<StatResponse>, KernelError> {
        let kernel = self.kernel.clone();
        let owned_paths = paths.to_vec();
        let context = ctx.clone();
        let prepared = run_blocking(move || kernel.prepare_shared_stats(&owned_paths, &context))
            .await
            .map_err(unavailable)??;
        let cert = std::sync::LazyLock::new(|| self.native_agent_certificate(req, ctx));
        let mut results = Vec::with_capacity(paths.len());
        for (path, stat) in paths.iter().zip(prepared) {
            results.push(match stat {
                PreparedStat::Observed(stat) => stat_response(stat),
                PreparedStat::Native { zone, sources } => {
                    self.native_file_stat(path, &zone, sources, ctx, cert.as_deref())
                        .await?
                }
            });
        }
        Ok(results)
    }

    async fn native_file_stat(
        &self,
        path: &str,
        zone: &str,
        sources: NativeReadSources,
        ctx: &OperationContext,
        certificate: Option<&[u8]>,
    ) -> Result<StatResponse, KernelError> {
        let observations = self
            .observe_members(zone, sources, certificate, |member| async move {
                if member.local {
                    let kernel = self.kernel.clone();
                    let context = ctx.clone();
                    let stat = run_blocking(move || {
                        kernel.stat_selected_native_file(member.source(), &context)
                    })
                    .await
                    .map_err(unavailable)??;
                    return Ok(stat_response(stat));
                }
                let (mut client, request) = member.peer_request().await?;
                let response = client
                    .stat_native_file(request)
                    .await
                    .map_err(observation_error)?
                    .into_inner();
                if response.is_error
                    || (response.found
                        && (response.path != member.source().key
                            || response.zone_id != zone
                            || response.size < 0))
                {
                    return Err(unavailable(
                        "selected disk returned invalid file attributes",
                    ));
                }
                Ok(response)
            })
            .await?;
        let mut found = observations.into_iter().filter(|s| s.found);
        let Some(mut first) = found.next() else {
            return Ok(stat_response(None));
        };
        if let Some(second) = found.next() {
            if !(first.is_directory && second.is_directory && found.all(|s| s.is_directory)) {
                return Err(KernelError::InvalidPath(format!(
                    "multiple native entries at {path}"
                )));
            }
            return Ok(stat_response(Some(
                FileMetadata {
                    path: path.into(),
                    zone_id: Some(zone.into()),
                    entry_type: DT_DIR,
                    ..Default::default()
                }
                .into(),
            )));
        }
        first.path = path.into();
        Ok(first)
    }
}
