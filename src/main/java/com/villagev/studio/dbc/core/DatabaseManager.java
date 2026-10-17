package com.villagev.studio.dbc.core;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import ch.vorburger.mariadb4j.DB;
import ch.vorburger.mariadb4j.DBConfigurationBuilder;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;

public class DatabaseManager {
    private final Map<String, DB> activeDatabases = new java.util.concurrent.ConcurrentHashMap<>();
    private final Map<String, DatabaseConfig> activeConfigs = new java.util.concurrent.ConcurrentHashMap<>();
    private final File databasesDir = new File("databases");
    private final File binariesDir;
    private final ScheduledExecutorService watchdogExecutor = Executors.newSingleThreadScheduledExecutor();

    public DatabaseManager() {
        if (!databasesDir.exists()) {
            databasesDir.mkdirs();
        }
        this.binariesDir = BinaryManager.resolveBinariesDir(new File("mariaDB_binaries"));
        BinaryManager.ensureBinaries(this.binariesDir);
        cleanupZombies();
        startWatchdog();
    }

    public DatabaseManager(AppConfig appConfig) {
        this();
    }

    private void cleanupZombies() {
        ProcessHandle.allProcesses().forEach(p -> {
            p.info().command().ifPresent(cmd -> {
                String lowerCmd = cmd.toLowerCase();
                if (cmd.contains(binariesDir.getName()) && (lowerCmd.endsWith("mysqld")
                        || lowerCmd.endsWith("mysqld.exe")
                        || lowerCmd.endsWith("mariadbd")
                        || lowerCmd.endsWith("mariadbd.exe"))) {
                    System.out.println("Cleaning up orphaned database process from previous run: " + p.pid());
                    p.destroyForcibly();
                }
            });
        });
    }

    private boolean isDatabaseAlive(DatabaseConfig config) {
        String osExt = BinaryManager.isWindows() ? ".exe" : "";
        File mysqladmin = new File(new File(binariesDir, "bin"), "mysqladmin" + osExt);
        if (mysqladmin.exists()) {
            try {
                ProcessBuilder pb = new ProcessBuilder(
                        mysqladmin.getAbsolutePath(),
                        "--connect-timeout=3",
                        "-h", "127.0.0.1",
                        "--port=" + config.getPort(),
                        "ping");
                pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                Process p = pb.start();
                boolean finished = p.waitFor(5, TimeUnit.SECONDS);
                if (!finished) {
                    p.destroyForcibly();
                    return false;
                }
                // mysqladmin ping returns 0 if alive (even if access denied in some configs, or we check socket greeting)
                if (p.exitValue() == 0) {
                    return true;
                }
            } catch (Exception ignored) {
            }
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", config.getPort()), 3000);
            socket.setSoTimeout(3000);
            InputStream in = socket.getInputStream();
            int firstByte = in.read();
            return firstByte != -1;
        } catch (IOException e) {
            return false;
        }
    }

    private void startWatchdog() {
        watchdogExecutor.scheduleAtFixedRate(() -> {
            for (Map.Entry<String, DatabaseConfig> entry : activeConfigs.entrySet()) {
                String name = entry.getKey();
                DatabaseConfig config = entry.getValue();
                if (!isDatabaseAlive(config)) {
                    System.err.println("\n[WATCHDOG] WARNING: Database '" + name + "' on port " + config.getPort()
                            + " has crashed or hung!");
                    System.err.println("[WATCHDOG] Attempting to restart database '" + name + "'...");
                    stopDatabase(name);
                    boolean success = startDatabase(name, config);
                    if (success) {
                        System.out.println("[WATCHDOG] SUCCESS: Database '" + name + "' was successfully recovered!");
                    } else {
                        System.err.println("[WATCHDOG] ERROR: FAILED to recover database '" + name
                                + "'. It will remain disabled.");
                    }
                }
            }
        }, 30, 30, TimeUnit.SECONDS);
    }

    public boolean isRunning(String name) {
        return activeDatabases.containsKey(name);
    }

    public File getBinariesDir() {
        return binariesDir.getAbsoluteFile();
    }

    public synchronized boolean startDatabase(String name, DatabaseConfig config) {
        if (activeDatabases.containsKey(name)) {
            System.out.println("Database " + name + " is already running.");
            return true;
        }
        if (!name.matches("^[a-zA-Z0-9_-]+$")) {
            System.err.println("Invalid database name: '" + name
                    + "'. Only alphanumeric characters, hyphens, and underscores are allowed.");
            return false;
        }
        try {
            System.out.println("Starting database: " + name + " on port " + config.getPort() + "...");
            if (activeDatabases.isEmpty()) {
                BinaryManager.ensureBinaries(binariesDir);
            }
            BinaryManager.ensureExecutablePermissions(binariesDir);
            DBConfigurationBuilder configBuilder = DBConfigurationBuilder.newBuilder();
            configBuilder.setPort(config.getPort());
            configBuilder.addArg("--max-connect-errors=1000000");
            File dataDir = new File(databasesDir, name);
            configBuilder.setDataDir(dataDir);
            configBuilder.setBaseDir(binariesDir);
            configBuilder.setSecurityDisabled(false);
            if (BinaryManager.isCustomBinariesMode()) {
                configBuilder.setUnpackingFromClasspath(false);
            }
            DB db = DB.newEmbeddedDB(configBuilder.build());
            db.start();

            if (!config.getUsername().equals("root") || config.getPassword().length > 0) {
                if (!config.getUsername().matches("^[a-zA-Z0-9_]+$")) {
                    throw new IllegalArgumentException(
                            "Username must only contain alphanumeric characters and underscores.");
                }
                String safeUser = config.getUsername();
                String safePass = new String(config.getPassword()).replace("\\", "\\\\").replace("'", "''");
                String bindIp = config.getIp() != null && !config.getIp().isEmpty() ? config.getIp() : "127.0.0.1";
                if (!bindIp.matches("^[a-zA-Z0-9.-]+$") && !bindIp.equals("%")) {
                    throw new IllegalArgumentException("Invalid IP address or hostname in config.");
                }
                String sql = "CREATE DATABASE IF NOT EXISTS `" + name + "`; " +
                        "CREATE USER IF NOT EXISTS '" + safeUser + "'@'" + bindIp + "' IDENTIFIED BY '" + safePass
                        + "'; " +
                        "GRANT ALL PRIVILEGES ON `" + name + "`.* TO '" + safeUser + "'@'" + bindIp + "'; " +
                        "ALTER USER IF EXISTS '" + safeUser + "'@'" + bindIp + "' IDENTIFIED BY '" + safePass + "'; " +
                        "CREATE USER IF NOT EXISTS '" + safeUser + "'@'127.0.0.1' IDENTIFIED BY '" + safePass + "'; " +
                        "GRANT ALL PRIVILEGES ON `" + name + "`.* TO '" + safeUser + "'@'127.0.0.1'; " +
                        "ALTER USER IF EXISTS '" + safeUser + "'@'127.0.0.1' IDENTIFIED BY '" + safePass + "'; " +
                        "CREATE USER IF NOT EXISTS '" + safeUser + "'@'localhost' IDENTIFIED BY '" + safePass + "'; " +
                        "GRANT ALL PRIVILEGES ON `" + name + "`.* TO '" + safeUser + "'@'localhost'; " +
                        "ALTER USER IF EXISTS '" + safeUser + "'@'localhost' IDENTIFIED BY '" + safePass + "'; " +
                        "GRANT RELOAD, LOCK TABLES, PROCESS, SUPER, BINLOG MONITOR ON *.* TO '" + safeUser + "'@'127.0.0.1'; " +
                        "GRANT RELOAD, LOCK TABLES, PROCESS, SUPER, BINLOG MONITOR ON *.* TO '" + safeUser + "'@'localhost'; " +
                        "FLUSH PRIVILEGES;";
                try {
                    String configuredPassword = (config.getPassword() != null && config.getPassword().length > 0)
                            ? new String(config.getPassword())
                            : null;
                    String sysUser = System.getProperty("user.name", "root");
                    String[] adminCandidates = BinaryManager.isWindows()
                            ? new String[] { "root", safeUser }
                            : new String[] { sysUser, "root", safeUser };
                    String[] passCandidates = (configuredPassword != null)
                            ? new String[] { null, configuredPassword }
                            : new String[] { null };

                    boolean privilegesUpdated = false;
                    Exception lastException = null;
                    outer:
                    for (String adminUser : adminCandidates) {
                        for (String pass : passCandidates) {
                            try {
                                db.run(sql, adminUser, pass, null);
                                privilegesUpdated = true;
                                break outer;
                            } catch (Exception ex) {
                                lastException = ex;
                            }
                        }
                    }
                    if (!privilegesUpdated && lastException != null) {
                        throw lastException;
                    }
                } catch (Exception e) {
                    System.err.println(
                            "Warning: Failed to update user privileges. If you changed the password in config, you might need to update it manually in the database.");
                }
            }
            activeDatabases.put(name, db);
            activeConfigs.put(name, config);
            System.out.println("Database " + name + " successfully started!");
            return true;
        } catch (Exception e) {
            System.err.println("Failed to start database " + name + ": " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }

    public synchronized void stopDatabase(String name) {
        if (!activeDatabases.containsKey(name)) {
            System.out.println("Database " + name + " is not running (already stopped).");
            return;
        }
        DB db = activeDatabases.remove(name);
        DatabaseConfig config = activeConfigs.remove(name);
        if (db != null) {
            try {
                System.out.println("Stopping database: " + name + "...");
                if (config != null) {
                    String osExt = BinaryManager.isWindows() ? ".exe" : "";
                    File mysqladmin = new File(new File(binariesDir, "bin"), "mysqladmin" + osExt);
                    if (mysqladmin.exists()) {
                        File myCnf = File.createTempFile("myadmin", ".cnf");
                        myCnf.setReadable(false, false);
                        myCnf.setReadable(true, true);
                        myCnf.deleteOnExit();
                        try (java.io.FileOutputStream fos = new java.io.FileOutputStream(myCnf)) {
                            fos.write("[client]\npassword=\"".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                            String escapedPw = new String(config.getPassword())
                                    .replace("\\", "\\\\")
                                    .replace("\"", "\\\"");
                            byte[] pwBytes = escapedPw.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                            fos.write(pwBytes);
                            fos.write("\"\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                            java.util.Arrays.fill(pwBytes, (byte) 0);

                            ProcessBuilder pb = new ProcessBuilder(
                                    mysqladmin.getAbsolutePath(),
                                    "--defaults-file=" + myCnf.getAbsolutePath(),
                                    "-u", config.getUsername().isEmpty() ? "root" : config.getUsername(),
                                    "--port=" + config.getPort(),
                                    "-h", "127.0.0.1",
                                    "shutdown");
                            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                            Process p = pb.start();
                            p.waitFor(10, TimeUnit.SECONDS);
                        } finally {
                            myCnf.delete();
                        }
                    }
                }
                db.stop();
                System.out.println("Database " + name + " stopped.");
            } catch (Exception e) {
                System.err.println("Failed to stop database " + name + ": " + e.getMessage());
            }
        }
    }

    public void stopAll() {
        watchdogExecutor.shutdownNow();
        for (String name : new HashMap<>(activeDatabases).keySet()) {
            stopDatabase(name);
        }
    }
}
