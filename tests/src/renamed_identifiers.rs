/*
 * SPDX-FileCopyrightText: 2026 Coffey Labs LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hearth Mail: what an install from before the rename carries over (SPEC.md
//! §2.4): a trained spam filter moves to its new keys.

use crate::utils::server::TestServerBuilder;
use common::manager::{SPAM_CLASSIFIER_KEY, SPAM_TRAINER_KEY};
use registry::schema::enums::CompressionAlgo;

const OLD_TRAINER_KEY: &[u8] = b"STALWART_SPAM_TRAIN_DATA.lz4";
const OLD_CLASSIFIER_KEY: &[u8] = b"STALWART_SPAM_CLASSIFIER_MODEL.lz4";
/// The keys under inbuxa's name, until 2026-12-07.
const INBUXA_TRAINER_KEY: &[u8] = b"INBUXA_SPAM_TRAIN_DATA.lz4";
const INBUXA_CLASSIFIER_KEY: &[u8] = b"INBUXA_SPAM_CLASSIFIER_MODEL.lz4";

#[tokio::test(flavor = "multi_thread")]
async fn renamed_identifiers() {
    let test = TestServerBuilder::new("renamed_identifiers")
        .await
        .disable_services()
        .build()
        .await;

    println!("Running renamed identifier tests...");
    // A trained model under the pre-rename keys moves to the new ones.
    let blobs = test.server.blob_store();
    for (key, data) in [
        (OLD_TRAINER_KEY, &b"trainer"[..]),
        (OLD_CLASSIFIER_KEY, &b"classifier"[..]),
    ] {
        blobs
            .put_blob(key, data, CompressionAlgo::None)
            .await
            .unwrap();
    }
    migration::try_migrate(&test.server).await.unwrap();
    for (old, new, data) in [
        (OLD_TRAINER_KEY, SPAM_TRAINER_KEY, &b"trainer"[..]),
        (OLD_CLASSIFIER_KEY, SPAM_CLASSIFIER_KEY, &b"classifier"[..]),
    ] {
        assert_eq!(
            blobs.get_blob(new, 0..usize::MAX).await.unwrap().as_deref(),
            Some(data)
        );
        assert_eq!(blobs.get_blob(old, 0..usize::MAX).await.unwrap(), None);
    }

    // A blob already under the new key wins over a stale old one.
    blobs
        .put_blob(OLD_CLASSIFIER_KEY, b"stale", CompressionAlgo::None)
        .await
        .unwrap();
    migration::try_migrate(&test.server).await.unwrap();
    assert_eq!(
        blobs
            .get_blob(SPAM_CLASSIFIER_KEY, 0..usize::MAX)
            .await
            .unwrap()
            .as_deref(),
        Some(&b"classifier"[..])
    );
    assert_eq!(
        blobs
            .get_blob(OLD_CLASSIFIER_KEY, 0..usize::MAX)
            .await
            .unwrap(),
        None
    );

    // With nothing left to move, starting again changes nothing.
    migration::try_migrate(&test.server).await.unwrap();
    assert_eq!(
        blobs
            .get_blob(SPAM_TRAINER_KEY, 0..usize::MAX)
            .await
            .unwrap()
            .as_deref(),
        Some(&b"trainer"[..])
    );

    // A model under inbuxa's keys moves too; with both old names present
    // (a store that went through both renames), inbuxa's newer one wins.
    for key in [SPAM_TRAINER_KEY, SPAM_CLASSIFIER_KEY] {
        blobs.delete_blob(key).await.unwrap();
    }
    for (key, data) in [
        (INBUXA_TRAINER_KEY, &b"inbuxa trainer"[..]),
        (INBUXA_CLASSIFIER_KEY, &b"inbuxa classifier"[..]),
        (OLD_TRAINER_KEY, &b"older trainer"[..]),
        (OLD_CLASSIFIER_KEY, &b"older classifier"[..]),
    ] {
        blobs
            .put_blob(key, data, CompressionAlgo::None)
            .await
            .unwrap();
    }
    migration::try_migrate(&test.server).await.unwrap();
    for (new, data) in [
        (SPAM_TRAINER_KEY, &b"inbuxa trainer"[..]),
        (SPAM_CLASSIFIER_KEY, &b"inbuxa classifier"[..]),
    ] {
        assert_eq!(
            blobs.get_blob(new, 0..usize::MAX).await.unwrap().as_deref(),
            Some(data)
        );
    }
    for old in [
        INBUXA_TRAINER_KEY,
        INBUXA_CLASSIFIER_KEY,
        OLD_TRAINER_KEY,
        OLD_CLASSIFIER_KEY,
    ] {
        assert_eq!(blobs.get_blob(old, 0..usize::MAX).await.unwrap(), None);
    }
}
