package com.villagev.studio.dbc;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.DateTimeException;
import java.time.ZoneId;
import java.util.Map;
import java.util.Properties;
import java.util.TimeZone;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import com.villagev.studio.dbc.core.LogManager;
import com.villagev.studio.dbc.core.SecurityUtils;

public class Main {
    private static File appLockFile;
    private static RandomAccessFile appLockFileStream;
    private static FileLock appFileLock;
    private static final AtomicBoolean shuttingDown = new AtomicBoolean(false);

    public static void main(String[] args) {
        System.out.println("Starting Database Creator v" + getVersion() + "...");

        try {
            appLockFile = new File("dbc.lock");
            appLockFileStream = new RandomAccessFile(appLockFile, "rw");
            SecurityUtils.secureFile(appLockFile.toPath());
            appFileLock = appLockFileStream.getChannel().tryLock();
            if (appFileLock == null) {
                System.err.println(
                        "[CRITICAL] Another instance of Database Creator is already running in this directory.");
                System.err.println("Only one instance is allowed to prevent database corruption and port conflicts.");
                releaseAppLock();
                System.exit(1);
            }
        } catch (OverlappingFileLockException | IOException e) {
            System.err.println("[CRITICAL] Another instance of Database Creator is already running in this directory.");
            System.err.println("Only one instance is allowed to prevent database corruption and port conflicts.");
            System.exit(1);
        }

        com.villagev.studio.dbc.config.Manager configManager = new com.villagev.studio.dbc.config.Manager();
        configManager.loadConfig();
        com.villagev.studio.dbc.config.AppConfig config = configManager.getConfig();

        try {
            ZoneId zoneId = LogManager.resolveZoneId(config.getTimeZone());
            TimeZone.setDefault(TimeZone.getTimeZone(zoneId));
        } catch (DateTimeException e) {
            System.err.println("[CRITICAL] Invalid time-zone in config.toml: '" + config.getTimeZone() + "'");
            System.err.println("Please specify 'local', 'UTC', or a valid IANA time zone (e.g. 'Europe/Kyiv').");
            releaseAppLock();
            System.exit(1);
        }

        com.villagev.studio.dbc.core.LogManager.init(config.isLogs(), config.getLogLevel());
        System.setProperty("org.slf4j.simpleLogger.log.ch.vorburger.exec.ManagedProcess", "off");

        String tzSuffix = (config.getTimeZone() == null || config.getTimeZone().isBlank()
                || "local".equalsIgnoreCase(config.getTimeZone().trim())) ? " (local)" : "";
        System.out.println("Current timezone set to: " + TimeZone.getDefault().getID() + tzSuffix);
        System.out.println("Log level set to: " + config.getLogLevel().toUpperCase());

        checkRclone(config);

        com.villagev.studio.dbc.core.DatabaseManager dbManager = new com.villagev.studio.dbc.core.DatabaseManager(
                config);
        com.villagev.studio.dbc.core.BackupManager backupManager = new com.villagev.studio.dbc.core.BackupManager(
                dbManager);
        com.villagev.studio.dbc.core.TrashManager trashManager = new com.villagev.studio.dbc.core.TrashManager();
        com.villagev.studio.dbc.core.Scheduler scheduler = new com.villagev.studio.dbc.core.Scheduler(configManager,
                backupManager, trashManager);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (shuttingDown.compareAndSet(false, true)) {
                System.out.println("\n[SHUTDOWN] Stopping scheduler and active databases safely...");
                scheduler.stop();
                dbManager.stopAll();
                releaseAppLock();
                LogManager.close();
            }
        }, "dbc-shutdown-hook"));

        for (Map.Entry<String, com.villagev.studio.dbc.config.DatabaseConfig> entry : config.getDatabases()
                .entrySet()) {
            if (entry.getValue().isAutoStart()) {
                dbManager.startDatabase(entry.getKey(), entry.getValue());
            }
        }

        scheduler.start();

        com.villagev.studio.dbc.console.Manager consoleManager = new com.villagev.studio.dbc.console.Manager(
                configManager, dbManager, backupManager, trashManager);
        consoleManager.start();

        System.out.println("Goodbye!");
        if (shuttingDown.compareAndSet(false, true)) {
            scheduler.stop();
            dbManager.stopAll();
            releaseAppLock();
            LogManager.close();
        }
    }

    private static void releaseAppLock() {
        try {
            if (appFileLock != null && appFileLock.isValid()) {
                appFileLock.release();
            }
        } catch (Exception ignored) {
        }
        try {
            if (appLockFileStream != null) {
                appLockFileStream.close();
            }
        } catch (Exception ignored) {
        }
    }

    private static void checkRclone(com.villagev.studio.dbc.config.AppConfig config) {
        String backupType = config.getBackupType();
        if (!"google-drive".equalsIgnoreCase(backupType) && !"gdrive".equalsIgnoreCase(backupType)) {
            return;
        }
        String rclonePath = config.getGoogleDrive().getRclonePath();
        File rcloneFile = new File(rclonePath);
        boolean isNameValid = rcloneFile.getName().equals("rclone") || rcloneFile.getName().equals("rclone.exe");
        boolean isPathValid = rclonePath.equals("rclone") || rclonePath.equals("rclone.exe")
                || (rcloneFile.isAbsolute() && rcloneFile.exists());
        if (!isNameValid || !isPathValid) {
            System.out.println(
                    "\n[WARNING] Security: rclone-path must be 'rclone', 'rclone.exe', or a valid absolute path to the rclone executable.");
            System.out.println("[WARNING] Cloud backups to Google Drive will be disabled.\n");
            return;
        }
        try {
            Process process = new ProcessBuilder(rclonePath, "version")
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            boolean finished = process.waitFor(5, TimeUnit.SECONDS);
            if (finished && process.exitValue() == 0) {
                System.out.println("Rclone detected! Cloud backups are available.");
            } else {
                process.destroyForcibly();
                throw new RuntimeException("rclone check timed out");
            }
        } catch (Exception e) {
            System.out.println("\n[WARNING] 'rclone' is not installed or not found in PATH!");
            System.out.println("[WARNING] Cloud backups to Google Drive will not work.");
            System.out.println("[WARNING] Local encrypted .zip backups will still be created.\n");
        }
    }

    public static String getVersion() {
        for (String path : new String[] { "VERSION", "../VERSION", "../../VERSION" }) {
            File vf = new File(path);
            if (vf.isFile()) {
                try {
                    String v = Files.readString(vf.toPath(), StandardCharsets.UTF_8).trim();
                    if (!v.isEmpty()) {
                        return v;
                    }
                } catch (Exception ignored) {
                }
            }
        }
        try (InputStream is = Main.class.getResourceAsStream("/VERSION")) {
            if (is != null) {
                String v = new String(is.readAllBytes(), StandardCharsets.UTF_8).trim();
                if (!v.isEmpty()) {
                    return v;
                }
            }
        } catch (Exception ignored) {
        }
        try (InputStream is = Main.class.getResourceAsStream("/version.properties")) {
            if (is != null) {
                Properties props = new Properties();
                props.load(is);
                String ver = props.getProperty("version");
                if (ver != null && !ver.isBlank() && !ver.startsWith("${")) {
                    return ver;
                }
            }
        } catch (Exception ignored) {
        }
        String pkgVer = Main.class.getPackage() != null ? Main.class.getPackage().getImplementationVersion() : null;
        if (pkgVer != null && !pkgVer.isBlank()) {
            return pkgVer;
        }
        return "UNKNOWN";
    }
}
