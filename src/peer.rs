use crate::common::*;
use crate::database;
use hbb_common::{
    bytes::Bytes,
    log,
    rendezvous_proto::*,
    tokio::sync::{Mutex, RwLock},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{collections::HashMap, collections::HashSet, net::SocketAddr, sync::Arc, time::Instant};

type IpBlockMap = HashMap<String, ((u32, Instant), (HashSet<String>, Instant))>;
type UserStatusMap = HashMap<Vec<u8>, Arc<(Option<Vec<u8>>, bool)>>;
type IpChangesMap = HashMap<String, (Instant, HashMap<String, i32>)>;
lazy_static::lazy_static! {
    pub(crate) static ref IP_BLOCKER: Mutex<IpBlockMap> = Default::default();
    pub(crate) static ref USER_STATUS: RwLock<UserStatusMap> = Default::default();
    pub(crate) static ref IP_CHANGES: Mutex<IpChangesMap> = Default::default();
}
pub const IP_CHANGE_DUR: u64 = 180;
pub const IP_CHANGE_DUR_X2: u64 = IP_CHANGE_DUR * 2;
pub const DAY_SECONDS: u64 = 3600 * 24;
pub const IP_BLOCK_DUR: u64 = 60;
// Same bound as the Pro server: a longer id is not a normal RustDesk id or hostname,
// and every peer entry and punch-request record keeps its own copy.
pub const MAX_PEER_ID_LEN: usize = 253;

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub(crate) struct PeerInfo {
    #[serde(default)]
    pub(crate) ip: String,
}

pub(crate) struct Peer {
    pub(crate) socket_addr: SocketAddr,
    pub(crate) last_reg_time: Instant,
    pub(crate) guid: Vec<u8>,
    pub(crate) uuid: Bytes,
    pub(crate) pk: Bytes,
    // pub(crate) user: Option<Vec<u8>>,
    pub(crate) info: PeerInfo,
    // pub(crate) disabled: bool,
    pub(crate) reg_pk: (u32, Instant), // how often register_pk
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            socket_addr: "0.0.0.0:0".parse().unwrap(),
            last_reg_time: get_expired_time(),
            guid: Vec::new(),
            uuid: Bytes::new(),
            pk: Bytes::new(),
            info: Default::default(),
            // user: None,
            // disabled: false,
            reg_pk: (0, get_expired_time()),
        }
    }
}

pub(crate) type LockPeer = Arc<RwLock<Peer>>;

#[derive(Clone)]
pub(crate) struct PeerMap {
    map: Arc<RwLock<HashMap<String, LockPeer>>>,
    pub(crate) db: database::Database,
}

impl PeerMap {
    pub(crate) async fn new() -> ResultType<Self> {
        let db = get_arg_opt("DB_URL").unwrap_or_else(|| {
            let mut db = "db_v2.sqlite3".to_owned();
            #[cfg(all(windows, not(debug_assertions)))]
            {
                if let Some(path) = hbb_common::config::Config::icon_path().parent() {
                    db = format!("{}\\{}", path.to_str().unwrap_or("."), db);
                }
            }
            #[cfg(not(windows))]
            {
                db = format!("./{db}");
            }
            db
        });
        log::info!("DB_URL={}", db);
        let pm = Self {
            map: Default::default(),
            db: database::Database::new(&db).await?,
        };
        Ok(pm)
    }

    #[inline]
    pub(crate) async fn update_pk(
        &mut self,
        id: String,
        peer: LockPeer,
        addr: SocketAddr,
        uuid: Bytes,
        pk: Bytes,
        ip: String,
    ) -> register_pk_response::Result {
        log::info!("update_pk {} {:?} {:?} {:?}", id, addr, uuid, pk);
        // Serialize this identity through its durable write. Readers must never
        // observe a public key or online lease that the trusted database rejected.
        let mut w = peer.write().await;
        // The outer handler's read can become stale while another registration
        // is persisted. Apply the existing identity rule under the same lock as
        // the write so memory and the trusted database cannot diverge.
        if !w.uuid.is_empty()
            && (w.uuid != uuid || (w.info.ip != ip && w.pk != pk))
        {
            return register_pk_response::Result::UUID_MISMATCH;
        }
        let info = PeerInfo { ip };
        let info_str = match serde_json::to_string(&info) {
            Ok(value) => value,
            Err(err) => {
                log::error!("Cannot encode peer registration: {}", err);
                return register_pk_response::Result::SERVER_ERROR;
            }
        };
        let guid = if w.guid.is_empty() {
            match self.db.insert_peer(&id, &uuid, &pk, &info_str).await {
                Ok(guid) => guid,
                Err(err) => {
                    log::error!("db.insert_peer failed: {}", err);
                    return register_pk_response::Result::SERVER_ERROR;
                }
            }
        } else {
            if let Err(err) = self.db.update_pk(&w.guid, &id, &pk, &info_str).await {
                log::error!("db.update_pk failed: {}", err);
                return register_pk_response::Result::SERVER_ERROR;
            }
            w.guid.clone()
        };
        w.guid = guid;
        w.socket_addr = addr;
        w.uuid = uuid;
        w.pk = pk;
        w.last_reg_time = Instant::now();
        w.info = info;
        register_pk_response::Result::OK
    }

    #[inline]
    pub(crate) async fn get(&self, id: &str) -> Option<LockPeer> {
        let p = self.map.read().await.get(id).cloned();
        if p.is_some() {
            return p;
        } else if let Ok(Some(v)) = self.db.get_peer(id).await {
            let peer = Peer {
                guid: v.guid,
                uuid: v.uuid.into(),
                pk: v.pk.into(),
                // user: v.user,
                info: serde_json::from_str::<PeerInfo>(&v.info).unwrap_or_default(),
                // disabled: v.status == Some(0),
                ..Default::default()
            };
            let peer = Arc::new(RwLock::new(peer));
            // Concurrent database loads must converge on one in-memory lock.
            // Never replace a peer that another loader or registration published.
            let mut entries = self.map.write().await;
            let peer = entries.entry(id.to_owned()).or_insert(peer).clone();
            return Some(peer);
        }
        None
    }

    #[inline]
    pub(crate) async fn get_or(&self, id: &str) -> LockPeer {
        if let Some(p) = self.get(id).await {
            return p;
        }
        let mut w = self.map.write().await;
        if let Some(p) = w.get(id) {
            return p.clone();
        }
        let tmp = LockPeer::default();
        w.insert(id.to_owned(), tmp.clone());
        tmp
    }

    #[inline]
    pub(crate) async fn get_in_memory(&self, id: &str) -> Option<LockPeer> {
        self.map.read().await.get(id).cloned()
    }

    #[inline]
    pub(crate) async fn is_in_memory(&self, id: &str) -> bool {
        self.map.read().await.contains_key(id)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use sqlx::{Connection, SqliteConnection};

    #[tokio::test]
    async fn failed_registration_does_not_publish_an_uncommitted_identity() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.sqlite3");
        let path = path.to_str().unwrap();
        let db = database::Database::new(path).await.unwrap();
        let mut map = PeerMap { map: Default::default(), db };
        let mut fault = SqliteConnection::connect(path).await.unwrap();
        sqlx::query("CREATE TRIGGER reject_insert BEFORE INSERT ON peer BEGIN SELECT RAISE(ABORT, 'test write failure'); END")
            .execute(&mut fault).await.unwrap();
        let peer = map.get_or("910505").await;
        let address: SocketAddr = "192.0.2.1:30001".parse().unwrap();
        let result = map.update_pk("910505".into(), peer.clone(), address,
            Bytes::from_static(b"instance"), Bytes::from(vec![7; 32]), "192.0.2.1".into()).await;
        assert_eq!(result, register_pk_response::Result::SERVER_ERROR);
        assert!(map.db.get_peer("910505").await.unwrap().is_none());
        assert!(peer.read().await.pk.is_empty());
        assert!(peer.read().await.uuid.is_empty());
        assert!(peer.read().await.guid.is_empty());
        assert_ne!(peer.read().await.socket_addr, address);
        sqlx::query("DROP TRIGGER reject_insert").execute(&mut fault).await.unwrap();
        assert_eq!(map.update_pk("910505".into(), peer.clone(), address,
            Bytes::from_static(b"instance"), Bytes::from(vec![7; 32]), "192.0.2.1".into()).await,
            register_pk_response::Result::OK);
        assert_eq!(map.db.get_peer("910505").await.unwrap().unwrap().pk, vec![7; 32]);
        assert_eq!(&peer.read().await.pk[..], &[7; 32]);
    }

    #[tokio::test]
    async fn failed_identity_update_keeps_the_last_durable_identity() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.sqlite3");
        let path = path.to_str().unwrap();
        let db = database::Database::new(path).await.unwrap();
        let mut map = PeerMap { map: Default::default(), db };
        let peer = map.get_or("910606").await;
        let old_address: SocketAddr = "192.0.2.1:30001".parse().unwrap();
        assert_eq!(map.update_pk("910606".into(), peer.clone(), old_address,
            Bytes::from_static(b"instance"), Bytes::from(vec![7; 32]), "192.0.2.1".into()).await,
            register_pk_response::Result::OK);
        let mut fault = SqliteConnection::connect(path).await.unwrap();
        sqlx::query("CREATE TRIGGER reject_update BEFORE UPDATE ON peer BEGIN SELECT RAISE(ABORT, 'test write failure'); END")
            .execute(&mut fault).await.unwrap();
        let result = map.update_pk("910606".into(), peer.clone(), "192.0.2.1:30002".parse().unwrap(),
            Bytes::from_static(b"instance"), Bytes::from(vec![9; 32]), "192.0.2.1".into()).await;
        assert_eq!(result, register_pk_response::Result::SERVER_ERROR);
        assert_eq!(map.db.get_peer("910606").await.unwrap().unwrap().pk, vec![7; 32]);
        assert_eq!(&peer.read().await.pk[..], &[7; 32]);
        assert_eq!(peer.read().await.socket_addr, old_address);
        sqlx::query("DROP TRIGGER reject_update").execute(&mut fault).await.unwrap();
        assert_eq!(map.update_pk("910606".into(), peer.clone(), old_address,
            Bytes::from_static(b"instance"), Bytes::from(vec![9; 32]), "192.0.2.1".into()).await,
            register_pk_response::Result::OK);
        assert_eq!(&peer.read().await.pk[..], &[9; 32]);
    }
    #[tokio::test]
    async fn simultaneous_first_registrations_cannot_replace_a_committed_uuid() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.sqlite3");
        let db = database::Database::new(path.to_str().unwrap()).await.unwrap();
        let mut first = PeerMap { map: Default::default(), db };
        let mut second = first.clone();
        let peer = first.get_or("910707").await;
        // Both outer handlers saw an empty peer before the durable update.
        assert!(peer.read().await.uuid.is_empty());
        assert!(peer.read().await.uuid.is_empty());
        let address: SocketAddr = "192.0.2.1:30001".parse().unwrap();
        let (accepted, rejected) = tokio::join!(
            first.update_pk("910707".into(), peer.clone(), address,
                Bytes::from_static(b"first-instance"), Bytes::from(vec![7; 32]), "192.0.2.1".into()),
            second.update_pk("910707".into(), peer.clone(), "192.0.2.2:30002".parse().unwrap(),
                Bytes::from_static(b"second-instance"), Bytes::from(vec![9; 32]), "192.0.2.2".into())
        );
        assert_eq!(accepted, register_pk_response::Result::OK);
        assert_eq!(rejected, register_pk_response::Result::UUID_MISMATCH);
        let durable = first.db.get_peer("910707").await.unwrap().unwrap();
        let memory = peer.read().await;
        assert_eq!(durable.uuid, b"first-instance");
        assert_eq!(&memory.uuid[..], durable.uuid.as_slice());
        assert_eq!(durable.pk, vec![7; 32]);
        assert_eq!(&memory.pk[..], durable.pk.as_slice());
        assert_eq!(memory.socket_addr, address);
        assert_eq!(serde_json::from_str::<PeerInfo>(&durable.info).unwrap().ip, memory.info.ip);
    }

    #[tokio::test]
    async fn stale_ip_and_key_check_is_revalidated_before_persistence() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.sqlite3");
        let db = database::Database::new(path.to_str().unwrap()).await.unwrap();
        let mut map = PeerMap { map: Default::default(), db };
        let peer = map.get_or("910808").await;
        let original: SocketAddr = "192.0.2.1:30001".parse().unwrap();
        let moved: SocketAddr = "192.0.2.2:30002".parse().unwrap();
        let uuid = Bytes::from_static(b"same-instance");
        let old_key = Bytes::from(vec![7; 32]);
        let new_key = Bytes::from(vec![9; 32]);
        assert_eq!(map.update_pk("910808".into(), peer.clone(), original,
            uuid.clone(), old_key.clone(), "192.0.2.1".into()).await,
            register_pk_response::Result::OK);
        // A delayed address-only request passed its outer check with old_key.
        assert_eq!(peer.read().await.pk, old_key);
        // This legitimate same-address key update wins before the delayed write.
        assert_eq!(map.update_pk("910808".into(), peer.clone(), original,
            uuid.clone(), new_key.clone(), "192.0.2.1".into()).await,
            register_pk_response::Result::OK);
        let accepted_at = peer.read().await.last_reg_time;
        assert_eq!(map.update_pk("910808".into(), peer.clone(), moved,
            uuid.clone(), old_key, "192.0.2.2".into()).await,
            register_pk_response::Result::UUID_MISMATCH);
        let durable = map.db.get_peer("910808").await.unwrap().unwrap();
        assert_eq!(durable.pk, vec![9; 32]);
        assert_eq!(serde_json::from_str::<PeerInfo>(&durable.info).unwrap().ip, "192.0.2.1");
        assert_eq!(peer.read().await.socket_addr, original);
        assert_eq!(peer.read().await.last_reg_time, accepted_at);
        assert_eq!(map.update_pk("910808".into(), peer.clone(), moved,
            uuid, new_key, "192.0.2.2".into()).await,
            register_pk_response::Result::OK);
        assert_eq!(peer.read().await.socket_addr, moved);
    }

    #[tokio::test]
    async fn concurrent_database_loads_share_one_identity_lock() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identity.sqlite3");
        let db = database::Database::new(path.to_str().unwrap()).await.unwrap();
        let map = PeerMap { map: Default::default(), db };
        map.db.insert_peer("910909", b"persisted-instance", &[7; 32], "{\"ip\":\"192.0.2.1\"}").await.unwrap();
        let (first, second) = tokio::join!(map.get("910909"), map.get("910909"));
        let first = first.unwrap();
        let second = second.unwrap();
        assert!(Arc::ptr_eq(&first, &second), "one durable identity acquired independent write locks");
        assert!(Arc::ptr_eq(&first, &map.get_in_memory("910909").await.unwrap()));
    }

}
