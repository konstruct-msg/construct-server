use super::*;
use construct_server_shared::{auth_service::core::membership_change, context::AppContext};

#[tokio::test]
#[serial]
async fn warm_key_and_device_delivery_survive_a_closed_pool_but_not_invalidation() {
    let Some(h) = build_harness(StealthTokenPolicy::Warn).await else {
        return;
    };
    let (id, devices, address) = account_addressed_by_key(&h).await;
    let send = || sealed_to_device(&address, &devices[0]);
    assert_eq!(
        dispatch_sealed_sender(&h.ctx, &send())
            .await
            .unwrap()
            .recipient_active_devices,
        devices
    );
    let mut warm = (*h.ctx).clone();
    let closed = DbPool::connect_lazy(&database_url()).unwrap();
    closed.close().await;
    warm.db_pool = Arc::new(closed);
    let warm = Arc::new(warm);
    assert_eq!(
        dispatch_sealed_sender(&warm, &send())
            .await
            .unwrap()
            .recipient_active_devices,
        devices
    );
    let mut conn = h.ctx.redis_conn.clone();
    let len = async |device: &str, conn: &mut redis::aio::ConnectionManager| {
        redis::cmd("XLEN")
            .arg(format!("delivery:offline:{id}:{device}"))
            .query_async::<usize>(conn)
            .await
            .unwrap()
    };
    assert_eq!(len(&devices[0], &mut conn).await, 2);
    assert_eq!(len(&devices[1], &mut conn).await, 0);

    let app = AppContext {
        db_pool: h.ctx.db_pool.clone(),
        queue: Arc::new(tokio::sync::Mutex::new(h.ctx.queue.clone())),
        auth_manager: h.ctx.auth_manager.clone(),
        config: h.ctx.config.clone(),
    };
    let mut another = (*h.ctx).clone();
    another.routes = Default::default();
    let another = Arc::new(another);
    assert_eq!(
        dispatch_sealed_sender(&another, &send())
            .await
            .unwrap()
            .recipient_active_devices,
        devices
    );
    let mut tx = membership_change(&app, &id).await.unwrap();
    // Invalidation must already be visible. A new snapshot cannot pass
    // through the writer lock and refill the old version before commit.
    assert!(dispatch_sealed_sender(&warm, &send()).await.is_err());
    let reader = another
        .routes
        .devices(&another.db_pool, &another.config.redis_url, id);
    tokio::pin!(reader);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut reader)
            .await
            .is_err()
    );
    let linked = random_device();
    construct_db::create_device_in(
        &mut tx,
        construct_db::CreateDeviceData {
            device_id: linked.clone(),
            server_hostname: "test".into(),
            verifying_key: random_bytes32().to_vec(),
            identity_public: random_bytes32().to_vec(),
            signed_prekey_public: random_bytes32().to_vec(),
            signed_prekey_signature: vec![0; 64],
            crypto_suites: "[]".into(),
            supports_pq_ratchet: false,
        },
        Some(id),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut all = devices.clone();
    all.push(linked.clone());
    all.sort();
    let mut observed = reader.await.unwrap();
    observed.sort();
    assert_eq!(observed, all);
    assert_eq!(
        dispatch_sealed_sender(&h.ctx, &sealed_to_device(&address, &linked))
            .await
            .unwrap()
            .recipient_active_devices,
        all
    );
    assert_eq!(len(&linked, &mut conn).await, 1);

    let app = Arc::new(app);
    construct_server_shared::auth_service::core::deactivate_device_unless_primary(
        &app, &id, &linked, "test",
    )
    .await
    .unwrap();
    for ctx in [&h.ctx, &another] {
        assert_eq!(
            dispatch_sealed_sender(ctx, &send())
                .await
                .unwrap()
                .recipient_active_devices,
            devices
        );
    }
    assert_eq!(len(&linked, &mut conn).await, 1);
    let mut tx = membership_change(&app, &id).await.unwrap();
    construct_db::delete_user_account_in(&mut tx, &id, b"test")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        dispatch_sealed_sender(&h.ctx, &send())
            .await
            .unwrap()
            .recipient_active_devices
            .is_empty()
    );
    assert_eq!(len(&devices[0], &mut conn).await, 5);
    del(&mut conn, &[format!("revoked_device:{linked}")]).await;
    forget_account(&h, id, &all).await;
}
