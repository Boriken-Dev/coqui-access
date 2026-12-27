//! Shared table factories and counting wrapper for `session` and `flow` integration tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use coqui_access_kit::{
    Keyed, MemoryTable, Mutate, Revision, Snapshot, SourceError, Table, UpdateOne,
};

pub trait StoreFactory<R> {
    fn fresh(&self) -> Arc<dyn Table<R>>;
}

pub struct MemoryFactory;

impl<R: Keyed + Clone + Send + 'static> StoreFactory<R> for MemoryFactory {
    fn fresh(&self) -> Arc<dyn Table<R>> {
        Arc::new(MemoryTable::new())
    }
}

#[allow(dead_code)]
pub struct CountingTable<R> {
    inner: Arc<dyn Table<R>>,
    writes: AtomicUsize,
    loads: AtomicUsize,
    pub refuse_writes: AtomicBool,
    pub fail_put_new: AtomicBool,
    pub fail_removes: AtomicBool,
    pub fail_of_account: AtomicBool,
    pub fail_reads: AtomicBool,
    pub invalid_reads: AtomicBool,
    pub fail_sweeps: AtomicBool,
}

#[allow(dead_code)]
impl<R> CountingTable<R> {
    pub fn new(inner: Arc<dyn Table<R>>) -> Self {
        Self {
            inner,
            writes: AtomicUsize::new(0),
            loads: AtomicUsize::new(0),
            refuse_writes: AtomicBool::new(false),
            fail_put_new: AtomicBool::new(false),
            fail_removes: AtomicBool::new(false),
            fail_of_account: AtomicBool::new(false),
            fail_reads: AtomicBool::new(false),
            invalid_reads: AtomicBool::new(false),
            fail_sweeps: AtomicBool::new(false),
        }
    }

    pub fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    /// How often the whole table was read.
    pub fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }

    fn check_read(&self) -> Result<(), SourceError> {
        if self.invalid_reads.load(Ordering::SeqCst) {
            Err(SourceError::invalid("corrupt table"))
        } else if self.fail_reads.load(Ordering::SeqCst) {
            Err(SourceError::unavailable("table read failed"))
        } else {
            Ok(())
        }
    }

    fn check_write(&self) -> Result<(), SourceError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.refuse_writes.load(Ordering::SeqCst) {
            Err(SourceError::unavailable("table write refused"))
        } else {
            Ok(())
        }
    }
}

impl<R: Keyed + Clone + Send + 'static> Table<R> for CountingTable<R> {
    fn load(&self) -> Result<Snapshot<R>, SourceError> {
        self.check_read()?;
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.inner.load()
    }

    fn changes_since(&self, since: Revision) -> Result<Option<Snapshot<R>>, SourceError> {
        self.check_read()?;
        self.inner.changes_since(since)
    }

    fn put(&self, record: R) -> Result<(), SourceError> {
        self.check_write()?;
        self.inner.put(record)
    }

    fn put_new(&self, record: R) -> Result<(), SourceError> {
        self.check_write()?;
        if self.fail_put_new.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("put_new failed"));
        }
        self.inner.put_new(record)
    }

    fn remove(&self, key: &str) -> Result<bool, SourceError> {
        self.check_write()?;
        if self.fail_removes.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("remove failed"));
        }
        self.inner.remove(key)
    }

    fn update_one(&self, key: &str, make: &mut UpdateOne<'_, R>) -> Result<(), SourceError> {
        self.check_read()?;
        self.check_write()?;
        self.inner.update_one(key, make)
    }

    fn mutate(&self, make: &mut Mutate<'_, R>) -> Result<(), SourceError> {
        self.check_read()?;
        self.check_write()?;
        self.inner.mutate(make)
    }

    fn get(&self, key: &str) -> Result<Option<R>, SourceError> {
        self.check_read()?;
        self.inner.get(key)
    }

    fn of_account(&self, account: &str) -> Result<Vec<R>, SourceError> {
        self.check_read()?;
        if self.fail_of_account.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("of_account failed"));
        }
        self.inner.of_account(account)
    }

    fn remove_account(&self, account: &str) -> Result<usize, SourceError> {
        self.check_write()?;
        self.inner.remove_account(account)
    }

    fn remove_where(&self, condition: &mut dyn FnMut(&R) -> bool) -> Result<usize, SourceError> {
        self.check_read()?;
        if self.fail_sweeps.load(Ordering::SeqCst) {
            return Err(SourceError::unavailable("sweep write refused"));
        }
        if self.refuse_writes.load(Ordering::SeqCst) {
            self.writes.fetch_add(1, Ordering::SeqCst);
            return Err(SourceError::unavailable("table write refused"));
        }
        let removed = self.inner.remove_where(condition)?;
        if removed > 0 {
            self.writes.fetch_add(1, Ordering::SeqCst);
        }
        Ok(removed)
    }
}

#[cfg(feature = "db-sqlite")]
pub mod db {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use coqui_access::guatiao::{FromValue, ToValue};
    use coqui_access_kit::db::{AccessTables, TableNames};
    use coqui_access_kit::{Keyed, Table};
    use coqui_db::records::{RecordSchema, Store};
    use coqui_db::testing::TestSchema;
    use coqui_db::{Location, Settings};

    use super::StoreFactory;

    pub const POSTGRES: &str = "COQUI_ACCESS_TEST_POSTGRES_URL";

    pub struct DbFactory {
        pub tables: AccessTables,
        location: Location,
        schema_name: &'static str,
        kind_prefix: &'static str,
        next_kind: AtomicUsize,
        // Dropped after the store opened on it.
        _place: Place,
    }

    enum Place {
        Directory { _dir: tempfile::TempDir },
        Schema { _schema: TestSchema },
    }

    impl DbFactory {
        pub fn sqlite(
            schema_name: &'static str,
            file_name: &str,
            kind_prefix: &'static str,
        ) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let location = Location::file(&dir.path().join(file_name));
            Self::open_at(
                location,
                schema_name,
                kind_prefix,
                Place::Directory { _dir: dir },
            )
        }

        pub fn postgres(schema_name: &'static str, kind_prefix: &'static str) -> Self {
            let server = std::env::var(POSTGRES)
                .unwrap_or_else(|_| panic!("{POSTGRES} names no PostgreSQL server for this test"));
            let schema = TestSchema::create(&server).unwrap();
            Self::open_at(
                schema.location(),
                schema_name,
                kind_prefix,
                Place::Schema { _schema: schema },
            )
        }

        fn open_at(
            location: Location,
            schema_name: &'static str,
            kind_prefix: &'static str,
            place: Place,
        ) -> Self {
            let schema = Self::schema(schema_name);
            let store = Store::open(location.clone(), &schema, Settings::default()).unwrap();
            Self {
                tables: AccessTables::new(Arc::new(store), TableNames::default()),
                location,
                schema_name,
                kind_prefix,
                next_kind: AtomicUsize::new(0),
                _place: place,
            }
        }

        fn schema(schema_name: &str) -> RecordSchema {
            AccessTables::declare(
                RecordSchema::builder(schema_name, 1),
                &TableNames::default(),
            )
            .build()
            .unwrap()
        }

        #[allow(dead_code)]
        pub fn open_another(&self) -> AccessTables {
            let store = Store::open(
                self.location.clone(),
                &Self::schema(self.schema_name),
                Settings::default(),
            )
            .unwrap();
            AccessTables::new(Arc::new(store), TableNames::default())
        }
    }

    impl<R: Keyed + ToValue + FromValue + Clone + Send + 'static> StoreFactory<R> for DbFactory {
        fn fresh(&self) -> Arc<dyn Table<R>> {
            let n = self.next_kind.fetch_add(1, Ordering::SeqCst);
            let kind: &'static str =
                Box::leak(format!("{}:{n}", self.kind_prefix).into_boxed_str());
            Arc::new(self.tables.table::<R>(kind))
        }
    }
}
