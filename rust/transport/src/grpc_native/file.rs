//! Resolve ordinary metadata requests against the installations owning external files.
use super::{members::NativeMember, observation_error, unavailable};
use crate::grpc::{run_blocking, stat_response, AuthedRequest, VfsServiceImpl};
use kernel::abc::meta_store::{FileMetadata, NativeReadSources, DT_DIR};
use kernel::kernel::vfs_proto::{NativeFileReadRequest, StatResponse};
use kernel::kernel::{KernelError, OperationContext, PreparedRead, PreparedStat, SysReadResult};
use tonic::Request;

pub(super) struct ObservedFile {
    pub(super) stat: StatResponse,
    member: Option<NativeMember>,
}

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
                PreparedStat::Remote(selected) => {
                    self.published_stat(&selected, cert.as_deref(), ctx).await?
                }
                PreparedStat::Native { zone, sources } => {
                    self.observe_native_file(path, &zone, sources, ctx, cert.as_deref())
                        .await?
                        .stat
                }
            });
        }
        Ok(results)
    }

    pub(super) async fn observe_native_file(
        &self,
        path: &str,
        zone: &str,
        sources: NativeReadSources,
        ctx: &OperationContext,
        certificate: Option<&[u8]>,
    ) -> Result<ObservedFile, KernelError> {
        let observations = self
            .observe_members(zone, sources, certificate, |member| async move {
                if member.local {
                    let kernel = self.kernel.clone();
                    let context = ctx.clone();
                    let selected = member.clone();
                    let stat = run_blocking(move || {
                        kernel.stat_selected_native_file(selected.source(), &context)
                    })
                    .await
                    .map_err(unavailable)??;
                    return Ok((stat_response(stat), member));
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
                Ok((response, member))
            })
            .await?;
        let mut found = observations.into_iter().filter(|(s, _)| s.found);
        let Some((mut first, member)) = found.next() else {
            return Ok(ObservedFile {
                stat: stat_response(None),
                member: None,
            });
        };
        if let Some((second, _)) = found.next() {
            if !(first.is_directory && second.is_directory && found.all(|(s, _)| s.is_directory)) {
                return Err(KernelError::AmbiguousPath(path.to_owned()));
            }
            return Ok(ObservedFile {
                stat: stat_response(Some(
                    FileMetadata {
                        path: path.into(),
                        zone_id: Some(zone.into()),
                        entry_type: DT_DIR,
                        ..Default::default()
                    }
                    .into(),
                )),
                member: None,
            });
        }
        first.path = path.into();
        Ok(ObservedFile {
            stat: first,
            member: Some(member),
        })
    }

    pub(crate) async fn shared_file_read<T: AuthedRequest>(
        &self,
        request: &Request<T>,
        path: &str,
        ctx: &OperationContext,
        timeout_ms: u64,
        range: contracts::FileRange,
    ) -> Result<SysReadResult, KernelError> {
        let kernel = self.kernel.clone();
        let input = path.to_owned();
        let caller = ctx.clone();
        let prepared =
            run_blocking(move || kernel.prepare_shared_read(&input, &caller, timeout_ms, range))
                .await
                .map_err(unavailable)??;
        if let PreparedRead::Ready(read) = prepared {
            return Ok(read);
        }
        let certificate = self.native_agent_certificate(request, ctx);
        self.finish_file_read(
            prepared,
            path,
            ctx,
            range,
            self.max_message_bytes,
            certificate.as_deref(),
        )
        .await
    }

    pub(crate) async fn shared_batch_reads<T: AuthedRequest>(
        &self,
        request: &Request<T>,
        inputs: Vec<kernel::kernel::ReadRequest>,
        ctx: &OperationContext,
        device: Option<std::num::NonZeroU64>,
    ) -> Result<Vec<Result<SysReadResult, KernelError>>, tonic::Status> {
        let kernel = self.kernel.clone();
        let caller = ctx.clone();
        let (prepared, inputs) = run_blocking(move || {
            let reads = match device {
                Some(id) => kernel.prepare_device_reads(&inputs, &caller, id),
                None => kernel.prepare_shared_batch_reads(&inputs, &caller),
            };
            (reads, inputs)
        })
        .await?;
        let cap = self
            .kernel
            .read_batch_max_aggregate_bytes()
            .min(self.max_message_bytes);
        let mut available = cap;
        for item in &prepared {
            if let Ok(PreparedRead::Ready(read)) = item {
                available = available
                    .checked_sub(read.data.as_ref().map_or(0, Vec::len))
                    .ok_or_else(|| {
                        tonic::Status::resource_exhausted("batch read exceeds the response limit")
                    })?;
            }
        }
        let certificate = std::sync::LazyLock::new(|| self.native_agent_certificate(request, ctx));
        let mut result = Vec::with_capacity(inputs.len());
        for (item, input) in prepared.into_iter().zip(inputs) {
            let read = match item {
                Ok(PreparedRead::Ready(read)) => Ok(read),
                Ok(native) => {
                    let range = contracts::FileRange {
                        offset: input.offset,
                        length: input.len,
                    };
                    let read = self
                        .finish_file_read(
                            native,
                            &input.path,
                            ctx,
                            range,
                            available,
                            certificate.as_deref(),
                        )
                        .await;
                    if let Ok(read) = &read {
                        available = available
                            .checked_sub(read.data.as_ref().map_or(0, Vec::len))
                            .ok_or_else(|| {
                                tonic::Status::resource_exhausted(
                                    "batch read exceeds the response limit",
                                )
                            })?;
                    }
                    read
                }
                Err(error) => Err(error),
            };
            result.push(read);
        }
        Ok(result)
    }

    pub(super) async fn finish_file_read(
        &self,
        mut prepared: PreparedRead,
        path: &str,
        ctx: &OperationContext,
        range: contracts::FileRange,
        budget: usize,
        certificate: Option<&[u8]>,
    ) -> Result<SysReadResult, KernelError> {
        use kernel::kernel::vfs_proto::mounted_file_read_response::Result as ReadReply;
        let (zone, sources, origin) = loop {
            match prepared {
                PreparedRead::Ready(read) => return Ok(read),
                PreparedRead::Native {
                    zone,
                    sources,
                    origin,
                } => break (zone, sources, origin),
                PreparedRead::Mounted { selected, origin } => {
                    let member = self
                        .authorize_published_member(&selected, certificate, ctx)
                        .await?;
                    let (origin, redirect) = run_blocking(move || {
                        let link = origin.admitted_link(&selected)?;
                        Ok::<_, KernelError>((origin, link))
                    })
                    .await
                    .map_err(unavailable)??;
                    if let Some(link) = redirect {
                        prepared = link;
                        continue;
                    }
                    match member.read(range, budget).await? {
                        ReadReply::Link(target) => {
                            prepared = run_blocking(move || origin.follow(&target))
                                .await
                                .map_err(unavailable)??;
                        }
                        ReadReply::File(f) => {
                            return Ok(SysReadResult {
                                data: Some(f.content),
                                entry_type: kernel::meta_store::DT_REG,
                                post_hook_needed: origin.post_hook_needed() || f.post_hook_needed,
                                content_id: (!f.content_id.is_empty()).then_some(f.content_id),
                                gen: f.gen,
                                stream_next_offset: None,
                            })
                        }
                    }
                }
            }
        };
        let observed = self
            .observe_native_file(path, &zone, sources, ctx, certificate)
            .await?;
        if !observed.stat.found {
            return Err(KernelError::FileNotFound(path.into()));
        }
        if observed.stat.entry_type != i32::from(kernel::meta_store::DT_REG) {
            return Err(KernelError::InvalidPath(format!(
                "expected a regular file at {path}"
            )));
        }
        let member = observed
            .member
            .ok_or_else(|| unavailable("file has no selected member"))?;
        let cap = budget.min(u32::MAX as usize) as u64;
        let requested = range.within(observed.stat.size as u64);
        if requested.end - requested.start > cap {
            return Err(KernelError::IOError(
                "file range exceeds the transport limit".into(),
            ));
        }
        // The selected source may have changed since Stat. Its open file determines EOF.
        let length = range.length.unwrap_or(cap).min(cap) as u32;
        let post_hook_needed = origin.post_hook_needed();
        member.check_membership()?;
        let fetch = async {
            if member.local {
                let selected = member.clone();
                let read = run_blocking(move || {
                    origin.read_local(selected.source(), range.offset, length)
                })
                .await
                .map_err(unavailable)??;
                return read
                    .map(|r| (r.bytes, r.size))
                    .ok_or_else(|| KernelError::FileNotFound(path.into()));
            }
            let (mut client, source) = member.peer_request().await?;
            let request = source.map(|source| NativeFileReadRequest {
                source: Some(source),
                offset: range.offset,
                length,
            });
            let r = client
                .read_native_file(request)
                .await
                .map_err(|error| {
                    if error.code() == tonic::Code::NotFound {
                        KernelError::FileNotFound(path.into())
                    } else {
                        observation_error(error)
                    }
                })?
                .into_inner();
            Ok((r.content, r.file_size))
        };
        let (content, size) = tokio::time::timeout_at(member.deadline(), fetch)
            .await
            .map_err(|_| unavailable("native file read deadline expired"))??;
        member.check_membership()?;
        let span = range.within(size);
        if span.end - span.start > cap {
            return Err(KernelError::IOError(
                "file range exceeds the response limit".into(),
            ));
        }
        if content.len() as u64 != span.end - span.start {
            return Err(unavailable(
                "selected disk did not return the full requested range",
            ));
        }
        Ok(SysReadResult {
            data: Some(content),
            entry_type: kernel::meta_store::DT_REG,
            post_hook_needed,
            content_id: None,
            gen: 0,
            stream_next_offset: None,
        })
    }
}
