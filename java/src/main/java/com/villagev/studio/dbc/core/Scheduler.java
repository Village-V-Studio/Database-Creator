package com.villagev.studio.dbc.core;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;
import com.villagev.studio.dbc.config.Manager;

public class Scheduler {
    private static final long RETRY_BACKOFF_MINUTES = 15L;
    private static final long TRASH_CLEANUP_INTERVAL_MINUTES = 60L;

    private final Manager configManager;
    private final BackupManager backupManager;
    private final TrashManager trashManager;
    private final ScheduledExecutorService executorService;
    private final ExecutorService backupExecutor;
    private final Map<String, Instant> lastBackupTimes = new ConcurrentHashMap<>();
    private final Map<String, Instant> lastAttemptTimes = new ConcurrentHashMap<>();
    private final Set<String> activeBackups = ConcurrentHashMap.newKeySet();
    private volatile Instant lastTrashCleanup = Instant.EPOCH;

    public Scheduler(Manager configManager, BackupManager backupManager) {
        this(configManager, backupManager, new TrashManager());
    }

    public Scheduler(Manager configManager, BackupManager backupManager, TrashManager trashManager) {
        this.configManager = configManager;
        this.backupManager = backupManager;
        this.trashManager = trashManager;
        this.executorService = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "dbc-scheduler");
            t.setDaemon(true);
            return t;
        });
        this.backupExecutor = Executors.newFixedThreadPool(2, r -> {
            Thread t = new Thread(r, "dbc-scheduled-backup");
            t.setDaemon(true);
            return t;
        });
    }

    public void start() {
        trashManager.cleanupExpiredTrash();
        lastTrashCleanup = Instant.now();
        executorService.scheduleAtFixedRate(this::checkBackups, 1, 1, TimeUnit.MINUTES);
    }

    public void stop() {
        executorService.shutdownNow();
        backupExecutor.shutdown();
        try {
            if (!backupExecutor.awaitTermination(30, TimeUnit.SECONDS)) {
                backupExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            backupExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private void checkBackups() {
        try {
            AppConfig config = configManager.getConfig();
            if (config == null)
                return;
            Instant now = Instant.now();
            if (Duration.between(lastTrashCleanup, now).toMinutes() >= TRASH_CLEANUP_INTERVAL_MINUTES) {
                trashManager.cleanupExpiredTrash();
                lastTrashCleanup = now;
            }
            for (Map.Entry<String, DatabaseConfig> entry : config.getDatabases().entrySet()) {
                String dbName = entry.getKey();
                DatabaseConfig dbConfig = entry.getValue();
                if (dbConfig == null || !dbConfig.isAutoBackup())
                    continue;
                if (!backupManager.isDatabaseRunning(dbName))
                    continue;

                Instant lastAttempt = lastAttemptTimes.get(dbName);
                if (lastAttempt != null && Duration.between(lastAttempt, now).toMinutes() < RETRY_BACKOFF_MINUTES) {
                    continue;
                }

                boolean hasPending = backupManager.hasPendingUpload(dbName);
                Instant lastBackup = lastBackupTimes.get(dbName);
                if (lastBackup == null || hasPending) {
                    Instant diskLastBackup = backupManager.getLatestBackupTime(dbName);
                    if (diskLastBackup != null && (lastBackup == null || diskLastBackup.isAfter(lastBackup))) {
                        lastBackup = diskLastBackup;
                        lastBackupTimes.put(dbName, diskLastBackup);
                    }
                }

                long intervalMinutes = Math.max(1, dbConfig.getBackupInterval()) * 60L;
                boolean dueFullBackup = lastBackup == null
                        || Duration.between(lastBackup, now).toMinutes() >= intervalMinutes;
                boolean dueUploadRetry = !dueFullBackup && hasPending;
                if (dueFullBackup || dueUploadRetry) {
                    if (activeBackups.add(dbName)) {
                        backupExecutor.submit(() -> {
                            try {
                                if (dueFullBackup) {
                                    boolean success = backupManager.runBackup(dbName, dbConfig, config, false);
                                    if (success) {
                                        lastBackupTimes.put(dbName, Instant.now());
                                    } else if (backupManager.hasPendingUpload(dbName)) {
                                        Instant diskAfter = backupManager.getLatestBackupTime(dbName);
                                        if (diskAfter != null) {
                                            lastBackupTimes.put(dbName, diskAfter);
                                        }
                                    }
                                } else {
                                    backupManager.retryPendingUpload(dbName, config);
                                }
                            } finally {
                                lastAttemptTimes.put(dbName, Instant.now());
                                activeBackups.remove(dbName);
                            }
                        });
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("Error during scheduled backup check: " + e.getMessage());
        }
    }
}
