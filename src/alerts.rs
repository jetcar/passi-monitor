//! Deterministic alert rule evaluation producing active warnings and persisted incidents.

use crate::{
    models::{
        ContainerSample, DbSample, HostSample, InfraPullStatus, OsUpdateStatus, SecuritySample,
    },
    store::MonitorStore,
};

#[allow(clippy::too_many_arguments)]
pub fn evaluate_host_and_containers(
    store: &MonitorStore,
    host: &HostSample,
    containers: &[ContainerSample],
    oom_deltas: &[(String, u64)],
    restart_deltas: &[(String, u64)],
    infra_pull: Option<&InfraPullStatus>,
    failed_units: &[String],
    now_ts: i64,
) {
    // Disk /
    if host.disk_root_total_b > 0 {
        let pct = (host.disk_root_used_b as f64 / host.disk_root_total_b as f64) * 100.0;
        let active = pct >= 80.0;
        let sev = if pct >= 90.0 { "crit" } else { "warn" };
        let _ = store.sync_incident(
            "disk_root_high",
            active,
            sev,
            "Диск / почти заполнен",
            &format!("Использовано {pct:.1}% корневого раздела /"),
            now_ts,
        );
    }

    // Disk /mnt/newdisk
    if host.disk_data_total_b > 0 {
        let pct = (host.disk_data_used_b as f64 / host.disk_data_total_b as f64) * 100.0;
        let active = pct >= 80.0;
        let sev = if pct >= 90.0 { "crit" } else { "warn" };
        let _ = store.sync_incident(
            "disk_data_high",
            active,
            sev,
            "Диск /mnt/newdisk почти заполнен",
            &format!("Использовано {pct:.1}% раздела /mnt/newdisk"),
            now_ts,
        );
    }

    // Low available RAM
    if host.mem_total_b > 0 {
        let avail_pct = (host.mem_avail_b as f64 / host.mem_total_b as f64) * 100.0;
        let active = avail_pct < 15.0;
        let sev = if avail_pct < 8.0 { "crit" } else { "warn" };
        let _ = store.sync_incident(
            "ram_low",
            active,
            sev,
            "Мало свободной оперативной памяти",
            &format!("Доступно {avail_pct:.1}% RAM"),
            now_ts,
        );
    }

    // Container health & state
    for c in containers {
        let bad = c.state != "running" || c.health == "unhealthy";
        let _ = store.sync_incident(
            &format!("container_unhealthy:{}", c.name),
            bad,
            "crit",
            &format!("Контейнер {} не в норме", c.name),
            &format!("state={}, health={}", c.state, c.health),
            now_ts,
        );
    }

    // OOM kills & restarts (event incidents)
    for (name, delta) in oom_deltas {
        if *delta > 0 {
            let _ = store.record_event_incident(
                &format!("container_oom:{name}"),
                "crit",
                &format!("OOM-килл в контейнере {name}"),
                &format!("Зафиксировано {delta} OOM kill событий"),
                now_ts,
            );
        }
    }
    for (name, delta) in restart_deltas {
        if *delta > 0 {
            let _ = store.record_event_incident(
                &format!("container_restart:{name}"),
                "warn",
                &format!("Перезапуск контейнера {name}"),
                &format!("Счётчик рестартов вырос на {delta}"),
                now_ts,
            );
        }
    }

    // passi-infra-pull & failed systemd units
    let pull_failed = infra_pull.and_then(|p| p.failed.as_deref()).is_some();
    let has_failed_units = !failed_units.is_empty();
    let infra_detail = if pull_failed && has_failed_units {
        format!(
            "passi-infra-pull failed; failed units: {}",
            failed_units.join(", ")
        )
    } else if pull_failed {
        format!(
            "passi-infra-pull failed: {}",
            infra_pull
                .and_then(|p| p.failed.as_deref())
                .unwrap_or("unknown")
        )
    } else {
        format!("Failed systemd units: {}", failed_units.join(", "))
    };
    let _ = store.sync_incident(
        "infra_pull_failed",
        pull_failed || has_failed_units,
        "crit",
        "Сбой инфраструктуры / systemd",
        &infra_detail,
        now_ts,
    );
}

pub fn evaluate_databases(store: &MonitorStore, db: &DbSample, now_ts: i64) {
    if db.pg_max_conn > 0 {
        let total = db.pg_active + db.pg_idle;
        let pct = (total as f64 / db.pg_max_conn as f64) * 100.0;
        let active = pct >= 75.0;
        let sev = if pct >= 90.0 { "crit" } else { "warn" };
        let _ = store.sync_incident(
            "pg_conn_high",
            active,
            sev,
            "Высокое число подключений PostgreSQL",
            &format!("{total} / {} подключений ({pct:.1}%)", db.pg_max_conn),
            now_ts,
        );
    }
}

pub fn evaluate_security(store: &MonitorStore, sec: &SecuritySample, now_ts: i64) {
    if sec.ssh_failed_delta >= 15 {
        let _ = store.record_event_incident(
            "ssh_bruteforce_spike",
            "warn",
            "Всплеск неудачных попыток SSH",
            &format!(
                "{} неудачных попыток входа за интервал",
                sec.ssh_failed_delta
            ),
            now_ts,
        );
    }
    if sec.http_4xx_delta >= 60 {
        let _ = store.record_event_incident(
            "http_4xx_spike",
            "warn",
            "Всплеск HTTP 4xx ответов",
            &format!("{} ответов 4xx за интервал", sec.http_4xx_delta),
            now_ts,
        );
    }
    if sec.http_5xx_delta >= 10 {
        let _ = store.record_event_incident(
            "http_5xx_spike",
            "crit",
            "Всплеск HTTP 5xx ошибок",
            &format!("{} ответов 5xx за интервал", sec.http_5xx_delta),
            now_ts,
        );
    }
}

pub fn evaluate_os_updates(store: &MonitorStore, os: Option<&OsUpdateStatus>, now_ts: i64) {
    let Some(os) = os else {
        return;
    };
    let detail = if os.reboot_pkgs.is_empty() {
        format!(
            "Ядро {}, запланирована авто-перезагрузка в 03:30 UTC",
            os.kernel
        )
    } else {
        format!(
            "Пакеты: {} (авто-перезагрузка в 03:30 UTC)",
            os.reboot_pkgs.join(", ")
        )
    };
    let _ = store.sync_incident(
        "os_reboot_required",
        os.reboot_required,
        "warn",
        "Требуется перезагрузка сервера",
        &detail,
        now_ts,
    );
}
