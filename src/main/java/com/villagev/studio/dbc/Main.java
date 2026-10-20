package com.villagev.studio.dbc;

import java.nio.charset.StandardCharsets;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicBoolean;

public class Main {
    private static java.io.RandomAccessFile appLockFileStream;
    private static final AtomicBoolean shuttingDown = new AtomicBoolean(false);

    public static void main(String[] args) {
        System.out.println("Starting Database Creator v" + getVersion() + "...");

        try {
            java.io.File lockFile = new java.io.File("dbc.lock");
            appLockFileStream = new java.io.RandomAccessFile(lockFile, "rw");
            java.nio.channels.FileLock lock = appLockFileStream.getChannel().tryLock();
            if (lock == null) {
                System.err.println(
                        "[CRITICAL] Another instance of Database Creator is already running in this directory.");
                System.err.println("Only one instance is allowed to prevent database corruption and port conflicts.");
                System.exit(1);
            }
            lockFile.deleteOnExit();
        } catch (java.nio.channels.OverlappingFileLockException | java.io.IOException e) {
            System.err.println("[CRITICAL] Another instance of Database Creator is already running in this directory.");
            System.err.println("Only one instance is allowed to prevent database corruption and port conflicts.");
            System.exit(1);
        }

        com.villagev.studio.dbc.config.Manager configManager = new com.villagev.studio.dbc.config.Manager();
        configManager.loadConfig();
        com.villagev.studio.dbc.config.AppConfig config = configManager.getConfig();

        try {
            java.time.ZoneId zoneId = java.time.ZoneId.of(config.getTimeZone());
            TimeZone.setDefault(TimeZone.getTimeZone(zoneId));
        } catch (java.time.DateTimeException e) {
            System.err.println("[CRITICAL] Invalid time-zone in config.toml: '" + config.getTimeZone() + "'");
            System.err.println("Please specify a valid IANA time zone (e.g. 'Europe/Kyiv' or 'UTC').");
            System.exit(1);
        }

        com.villagev.studio.dbc.core.LogManager.init(config.isLogs());
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", config.getLogLevel().toLowerCase());
        System.setProperty("org.slf4j.simpleLogger.log.ch.vorburger.exec.ManagedProcess", "off");

        System.out.println("Current timezone set to: " + TimeZone.getDefault().getID());
        System.out.println("Log level set to: " + config.getLogLevel().toUpperCase());

        checkRclone(config);

        com.villagev.studio.dbc.core.DatabaseManager dbManager = new com.villagev.studio.dbc.core.DatabaseManager(
                config);
        com.villagev.studio.dbc.core.BackupManager backupManager = new com.villagev.studio.dbc.core.BackupManager(
                dbManager);
        com.villagev.studio.dbc.core.Scheduler scheduler = new com.villagev.studio.dbc.core.Scheduler(configManager,
                backupManager);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (shuttingDown.compareAndSet(false, true)) {
                System.out.println("\n[SHUTDOWN] Stopping scheduler and active databases safely...");
                scheduler.stop();
                dbManager.stopAll();
            }
        }, "dbc-shutdown-hook"));

        for (java.util.Map.Entry<String, com.villagev.studio.dbc.config.DatabaseConfig> entry : config.getDatabases()
                .entrySet()) {
            if (entry.getValue().isAutoStart()) {
                dbManager.startDatabase(entry.getKey(), entry.getValue());
            }
        }

        scheduler.start();

        com.villagev.studio.dbc.console.Manager consoleManager = new com.villagev.studio.dbc.console.Manager(
                configManager, dbManager, backupManager);
        consoleManager.start();

        if (shuttingDown.compareAndSet(false, true)) {
            scheduler.stop();
            dbManager.stopAll();
        }
        System.out.println("Goodbye!");
    }

    private static void checkRclone(com.villagev.studio.dbc.config.AppConfig config) {
        String backupType = config.getBackupType();
        if (!"google-drive".equalsIgnoreCase(backupType) && !"gdrive".equalsIgnoreCase(backupType)) {
            return;
        }
        String rclonePath = config.getGoogleDrive().getRclonePath();
        java.io.File rcloneFile = new java.io.File(rclonePath);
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
            boolean finished = process.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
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
            java.io.File vf = new java.io.File(path);
            if (vf.isFile()) {
                try {
                    String v = java.nio.file.Files.readString(vf.toPath(), StandardCharsets.UTF_8).trim();
                    if (!v.isEmpty()) {
                        return v;
                    }
                } catch (Exception ignored) {
                }
            }
        }
        try (java.io.InputStream is = Main.class.getResourceAsStream("/VERSION")) {
            if (is != null) {
                String v = new String(is.readAllBytes(), StandardCharsets.UTF_8).trim();
                if (!v.isEmpty()) {
                    return v;
                }
            }
        } catch (Exception ignored) {
        }
        try (java.io.InputStream is = Main.class.getResourceAsStream("/version.properties")) {
            if (is != null) {
                java.util.Properties props = new java.util.Properties();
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
        return "1.1.7";
    }
}