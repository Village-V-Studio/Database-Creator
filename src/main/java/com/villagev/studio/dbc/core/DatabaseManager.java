package com.villagev.studio.dbc.core;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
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
        String exactBinPath = binariesDir.getAbsolutePath().replace("\\", "/").toLowerCase();
        String exactDataPath = databasesDir.getAbsolutePath().replace("\\", "/").toLowerCase();
        ProcessHandle.allProcesses().forEach(p -> {
            p.info().command().ifPresent(cmd -> {
                String normalizedCmd = cmd.replace("\\", "/").toLowerCase();
                boolean isDbBinary = normalizedCmd.endsWith("/mysqld")
                        || normalizedCmd.endsWith("/mysqld.exe")
                        || normalizedCmd.endsWith("/mariadbd")
                        || normalizedCmd.endsWith("/mariadbd.exe");
                boolean matchesOurPath = normalizedCmd.contains(exactBinPath);
                if (!matchesOurPath && isDbBinary) {
                    String cmdLine = p.info().commandLine().orElse("").replace("\\", "/").toLowerCase();
                    matchesOurPath = cmdLine.contains(exactDataPath) || cmdLine.contains(exactBinPath);
                }
                if (isDbBinary && matchesOurPath) {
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
                    synchronized (this) {
                        if (!activeConfigs.containsKey(name)) {
                            continue;
                        }
                        System.err.println("\n[WATCHDOG] WARNING: Database '" + name + "' on port " + config.getPort()
                                + " has crashed or hung!");
                        System.err.println("[WATCHDOG] Attempting to restart database '" + name + "'...");
                        stopDatabase(name);
                        boolean success = startDatabase(name, config);
                        if (success) {
                            System.out
                                    .println("[WATCHDOG] SUCCESS: Database '" + name + "' was successfully recovered!");
                        } else {
                            System.err.println("[WATCHDOG] ERROR: FAILED to recover database '" + name
                                    + "'. It will remain disabled.");
                        }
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

    private void executeSqlSecurely(DB db, int port, String sql, String adminUser, char[] password) throws Exception {
        if (password == null || password.length == 0) {
            db.run(sql, adminUser, null, null);
            return;
        }
        String osExt = BinaryManager.isWindows() ? ".exe" : "";
        File mysqlExe = new File(new File(binariesDir, "bin"), "mysql" + osExt);
        if (!mysqlExe.exists()) {
            mysqlExe = new File(new File(binariesDir, "bin"), "mariadb" + osExt);
        }
        if (!mysqlExe.exists()) {
            db.run(sql, adminUser, new String(password), null);
            return;
        }
        File myCnf = File.createTempFile("dbc_sql", ".cnf");
        myCnf.setReadable(false, false);
        myCnf.setReadable(true, true);
        myCnf.deleteOnExit();
        try {
            try (FileOutputStream fos = new FileOutputStream(myCnf)) {
                fos.write("[client]\npassword=\"".getBytes(StandardCharsets.UTF_8));
                String escapedPw = new String(password)
                        .replace("\\", "\\\\")
                        .replace("\"", "\\\"");
                byte[] pwBytes = escapedPw.getBytes(StandardCharsets.UTF_8);
                fos.write(pwBytes);
                fos.write("\"\n".getBytes(StandardCharsets.UTF_8));
                Arrays.fill(pwBytes, (byte) 0);
            }
            List<String> cmd = new ArrayList<>();
            cmd.add(mysqlExe.getAbsolutePath());
            cmd.add("--defaults-file=" + myCnf.getAbsolutePath());
            cmd.add("-h");
            cmd.add("127.0.0.1");
            cmd.add("-P");
            cmd.add(String.valueOf(port));
            cmd.add("-u");
            cmd.add(adminUser);
            cmd.add("-e");
            cmd.add(sql);

            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            Process p = pb.start();
            boolean finished = p.waitFor(15, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                throw new RuntimeException("SQL execution timed out");
            }
            if (p.exitValue() != 0) {
                throw new RuntimeException("SQL client exited with code " + p.exitValue());
            }
        } finally {
            myCnf.delete();
        }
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

            String bindIp = config.getIp() != null && !config.getIp().isEmpty() ? config.getIp() : "127.0.0.1";
            if (!bindIp.matches("^[a-zA-Z0-9.-]+$") && !bindIp.equals("%")) {
                throw new IllegalArgumentException("Invalid IP address or hostname in config.");
            }

            DBConfigurationBuilder configBuilder = DBConfigurationBuilder.newBuilder();
            configBuilder.setPort(config.getPort());
            configBuilder.addArg("--max-connect-errors=1000000");
            if (!bindIp.equals("%")) {
                configBuilder.addArg("--bind-address=" + bindIp);
            }
            File dataDir = new File(databasesDir, name);
            configBuilder.setDataDir(dataDir);
            configBuilder.setBaseDir(binariesDir);
            configBuilder.setSecurityDisabled(false);
            if (BinaryManager.isCustomBinariesMode()) {
                configBuilder.setUnpackingFromClasspath(false);
            }
            DB db = DB.newEmbeddedDB(configBuilder.build());
            db.start();

            if (!config.getUsername().matches("^[a-zA-Z0-9_]+$")) {
                throw new IllegalArgumentException(
                        "Username must only contain alphanumeric characters and underscores.");
            }
            String safeUser = config.getUsername();
            String safePass = new String(config.getPassword()).replace("\\", "\\\\").replace("'", "''");
            String grantHost = bindIp.equals("0.0.0.0") ? "%" : bindIp;

            StringBuilder sqlBuilder = new StringBuilder();
            sqlBuilder.append("CREATE DATABASE IF NOT EXISTS `").append(name).append("`; ");
            sqlBuilder.append("DELETE FROM mysql.user WHERE User=''; ");

            if (!safeUser.equals("root") || config.getPassword().length > 0) {
                sqlBuilder.append("CREATE USER IF NOT EXISTS '").append(safeUser).append("'@'").append(grantHost)
                        .append("' IDENTIFIED BY '").append(safePass).append("'; ");
                sqlBuilder.append("GRANT ALL PRIVILEGES ON `").append(name).append("`.* TO '").append(safeUser)
                        .append("'@'").append(grantHost).append("'; ");
                sqlBuilder.append("ALTER USER IF EXISTS '").append(safeUser).append("'@'").append(grantHost)
                        .append("' IDENTIFIED BY '").append(safePass).append("'; ");

                sqlBuilder.append("CREATE USER IF NOT EXISTS '").append(safeUser)
                        .append("'@'127.0.0.1' IDENTIFIED BY '")
                        .append(safePass).append("'; ");
                sqlBuilder.append("GRANT ALL PRIVILEGES ON `").append(name).append("`.* TO '").append(safeUser)
                        .append("'@'127.0.0.1'; ");
                sqlBuilder.append("ALTER USER IF EXISTS '").append(safeUser).append("'@'127.0.0.1' IDENTIFIED BY '")
                        .append(safePass).append("'; ");

                sqlBuilder.append("CREATE USER IF NOT EXISTS '").append(safeUser)
                        .append("'@'localhost' IDENTIFIED BY '")
                        .append(safePass).append("'; ");
                sqlBuilder.append("GRANT ALL PRIVILEGES ON `").append(name).append("`.* TO '").append(safeUser)
                        .append("'@'localhost'; ");
                sqlBuilder.append("ALTER USER IF EXISTS '").append(safeUser).append("'@'localhost' IDENTIFIED BY '")
                        .append(safePass).append("'; ");

                sqlBuilder.append("GRANT RELOAD, LOCK TABLES, PROCESS, SUPER, BINLOG MONITOR ON *.* TO '")
                        .append(safeUser).append("'@'127.0.0.1'; ");
                sqlBuilder.append("GRANT RELOAD, LOCK TABLES, PROCESS, SUPER, BINLOG MONITOR ON *.* TO '")
                        .append(safeUser).append("'@'localhost'; ");

                if (config.getPassword().length > 0) {
                    sqlBuilder.append("ALTER USER IF EXISTS 'root'@'localhost' IDENTIFIED BY '").append(safePass)
                            .append("'; ");
                    sqlBuilder.append("ALTER USER IF EXISTS 'root'@'127.0.0.1' IDENTIFIED BY '").append(safePass)
                            .append("'; ");
                    sqlBuilder.append("ALTER USER IF EXISTS 'root'@'::1' IDENTIFIED BY '").append(safePass)
                            .append("'; ");
                }
            }
            sqlBuilder.append("FLUSH PRIVILEGES;");
            String sql = sqlBuilder.toString();

            try {
                char[] configuredPassword = (config.getPassword() != null && config.getPassword().length > 0)
                        ? config.getPassword()
                        : null;
                String sysUser = System.getProperty("user.name", "root");
                String[] adminCandidates = BinaryManager.isWindows()
                        ? new String[] { "root", safeUser }
                        : new String[] { sysUser, "root", safeUser };
                char[][] passCandidates = (configuredPassword != null)
                        ? new char[][] { null, configuredPassword }
                        : new char[][] { null };

                boolean privilegesUpdated = false;
                Exception lastException = null;
                outer: for (String adminUser : adminCandidates) {
                    for (char[] pass : passCandidates) {
                        try {
                            executeSqlSecurely(db, config.getPort(), sql, adminUser, pass);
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
                        try {
                            try (FileOutputStream fos = new FileOutputStream(myCnf)) {
                                fos.write("[client]\npassword=\"".getBytes(StandardCharsets.UTF_8));
                                String escapedPw = new String(config.getPassword())
                                        .replace("\\", "\\\\")
                                        .replace("\"", "\\\"");
                                byte[] pwBytes = escapedPw.getBytes(StandardCharsets.UTF_8);
                                fos.write(pwBytes);
                                fos.write("\"\n".getBytes(StandardCharsets.UTF_8));
                                Arrays.fill(pwBytes, (byte) 0);
                            }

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