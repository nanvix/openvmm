// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use mesh::rpc::RpcSend;

fn mapping() -> MappingParams {
    MappingParams {
        range: MemoryRange::new(0..4096),
        backing: MappingBacking::SnapshotMemfd {
            mappable: sparse_mmap::alloc_snapshot_memory(4096, "mapper-test")
                .unwrap()
                .into(),
            file_offset: 0,
        },
        writable: true,
        mapping_type: MappingType::Ram,
        policy: MemoryPolicy::none(),
    }
}

#[pal_async::async_test]
async fn snapshot_memfd_refuses_preexisting_multiple_mappers(_spawn: impl Spawn) {
    let mut task = MappingManagerTask::new();
    let (a, _a) = mesh::channel();
    let (b, _b) = mesh::channel();
    task.add_mapper(a, false).await.unwrap();
    task.add_mapper(b, false).await.unwrap();
    assert!(
        task.add_mapping(mapping())
            .await
            .unwrap_err()
            .to_string()
            .contains("multiple mappers")
    );
}

#[pal_async::async_test]
async fn snapshot_memfd_refuses_later_mapper_and_dma_export(_spawn: impl Spawn) {
    let mut task = MappingManagerTask::new();
    let (first, _first) = mesh::channel();
    task.add_mapper(first, false).await.unwrap();
    task.add_mapping(mapping()).await.unwrap();
    assert!(task.get_dma_target_mappings().is_empty());
    let (send, mut recv) = mesh::channel();
    let (second, _second) = mesh::channel();
    futures::join!(task.run(&mut recv), async {
        assert!(
            send.call_failable(
                MappingRequest::AddMapper,
                AddMapperParams {
                    send: second,
                    eager: false
                },
            )
            .await
            .is_err()
        );
        drop(send);
    });
}
