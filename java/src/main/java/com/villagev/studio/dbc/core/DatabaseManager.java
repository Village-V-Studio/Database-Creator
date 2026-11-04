package com.villagev.studio.dbc.core;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;

public class DatabaseManager {
    private final Map<String, Process> activeProcesses = new ConcurrentHashMap<>();
    private final Map<String, DatabaseConfig> activeConfigs = new ConcurrentHashMap<>();
    private final Map<String, char[]> lastKnownPasswords = new ConcurrentHashMap<>();
    private final File databasesDir = new File("databases");
    private final File binariesDir;
    private final ScheduledExecutorService watchdogExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "dbc-watchdog");
        t.setDaemon(true);
        return t;
    });
    private volatile boolean stopping = false;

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

    public static String resolveConnectHost(String configuredIp) {
        if (configuredIp == null || configuredIp.isBlank()) {
            return "127.0.0.1";
        }
        String ip = configuredIp.trim();
        if (ip.equals("0.0.0.0") || ip.equals("%") || ip.equals("localhost") || ip.equals("127.0.0.1")
                || ip.equals("::") || ip.equals("::1")) {
            return "127.0.0.1";
        }
        return ip;
    }

    private void cleanupZombies() {
        String exactBinPath = binariesDir.getAbsolutePath().replace("\\", "/").toLowerCase();
        String exactDataPath = databasesDir.getAbsolutePath().replace("\\", "/").toLowerCase();
        LogManager.debug("Scanning for orphaned database processes matching: " + exactDataPath);
        ProcessHandle.allProcesses().forEach(p -> {
            p.info().command().ifPresent(cmd -> {
                String normalizedCmd = cmd.replace("\\", "/").toLowerCase();
                boolean isDbBinary = normalizedCmd.endsWith("/mysqld")
                        || normalizedCmd.endsWith("/mysqld.exe")
                        || normalizedCmd.endsWith("/mariadbd")
                        || normalizedCmd.endsWith("/mariadbd.exe");
                String cmdLine = p.info().commandLine().orElse("").replace("\\", "/").toLowerCase();
                boolean matchesOurData = cmdLine.contains(exactDataPath);
                boolean matchesOurBin = cmdLine.isEmpty() && normalizedCmd.contains(exactBinPath);
                if (isDbBinary && (matchesOurData || matchesOurBin)) {
                    System.out.println("Cleaning up orphaned database process from previous run: " + p.pid());
                    p.destroy();
                    try {
                        for (int i = 0; i < 6 && p.isAlive(); i++) {
                            Thread.sleep(500);
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    if (p.isAlive()) {
                        p.destroyForcibly();
                    }
                }
            });
        });
    }

    private boolean isPortOpen(String host, int port, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private boolean checkDatabaseResponsiveOnce(DatabaseConfig config) {
        String host = resolveConnectHost(config.getIp());
        String osExt = BinaryManager.isWindows() ? ".exe" : "";
        File mysqladmin = new File(new File(binariesDir, "bin"), "mysqladmin" + osExt);
        if (!mysqladmin.exists()) {
            mysqladmin = new File(new File(binariesDir, "bin"), "mariadb-admin" + osExt);
        }
        if (mysqladmin.exists()) {
            try {
                ProcessBuilder pb = new ProcessBuilder(
                        mysqladmin.getAbsolutePath(),
                        "--connect-timeout=3",
                        "--protocol=tcp",
                        "-h", host,
                        "--port=" + config.getPort(),
                        "ping");
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                Process p = pb.start();
                boolean finished = p.waitFor(5, TimeUnit.SECONDS);
                if (!finished) {
                    p.destroyForcibly();
                    return false;
                }
                if (p.exitValue() == 0) {
                    LogManager.debug("Healthcheck ping OK for port " + config.getPort() + " (via mysqladmin)");
                    return true;
                }
            } catch (Exception ignored) {
            }
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, config.getPort()), 3000);
            socket.setSoTimeout(3000);
            InputStream in = socket.getInputStream();
            int firstByte = in.read();
            boolean alive = firstByte != -1;
            if (alive) {
                LogManager.debug("Healthcheck socket greeting OK for port " + config.getPort());
            }
            return alive;
        } catch (IOException e) {
            return false;
        }
    }

    private boolean isDatabaseAlive(String name, DatabaseConfig config) {
        Process proc = activeProcesses.get(name);
        if (proc != null && !proc.isAlive()) {
            return false;
        }
        if (checkDatabaseResponsiveOnce(config)) {
            return true;
        }
        try {
            Thread.sleep(1500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        if (proc != null && !proc.isAlive()) {
            return false;
        }
        return checkDatabaseResponsiveOnce(config);
    }

    private void startWatchdog() {
        watchdogExecutor.scheduleAtFixedRate(() -> {
            if (stopping) {
                return;
            }
            for (Map.Entry<String, DatabaseConfig> entry : activeConfigs.entrySet()) {
                if (stopping) {
                    return;
                }
                String name = entry.getKey();
                DatabaseConfig config = entry.getValue();
                LogManager.debug("Watchdog checking database '" + name + "' on port " + config.getPort() + "...");
                if (!isDatabaseAlive(name, config)) {
                    synchronized (this) {
                        if (stopping || !activeConfigs.containsKey(name)) {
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
        Process p = activeProcesses.get(name);
        return p != null && p.isAlive();
    }

    public File getBinariesDir() {
        return binariesDir.getAbsoluteFile();
    }

    private void recoverMisplacedDataDirIfNeeded(File dataDir) {
        File mysqlSysDir = new File(dataDir, "mysql");
        if (mysqlSysDir.isDirectory() && mysqlSysDir.list() != null && mysqlSysDir.list().length > 0) {
            return;
        }
        File misplacedDir = new File(binariesDir, "\"" + dataDir.getAbsolutePath() + "\"");
        File misplacedMysqlDir = new File(misplacedDir, "mysql");
        if (misplacedMysqlDir.isDirectory()) {
            System.out.println("[DatabaseManager] Recovering misplaced database directory from '"
                    + misplacedDir.getAbsolutePath() + "' to '" + dataDir.getAbsolutePath() + "'...");
            try {
                dataDir.mkdirs();
                try (var stream = Files.walk(misplacedDir.toPath())) {
                    stream.forEach(src -> {
                        try {
                            Path dest = dataDir.toPath().resolve(misplacedDir.toPath().relativize(src));
                            if (Files.isDirectory(src)) {
                                Files.createDirectories(dest);
                            } else {
                                Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING);
                            }
                        } catch (IOException ignored) {
                        }
                    });
                }
            } catch (Exception e) {
                System.err.println("[DatabaseManager] Warning: failed to recover misplaced data dir: " + e.getMessage());
            }
        }
    }

    private void initializeDataDirIfNeeded(File dataDir) throws Exception {
        recoverMisplacedDataDirIfNeeded(dataDir);
        File mysqlSysDir = new File(dataDir, "mysql");
        if (mysqlSysDir.isDirectory() && mysqlSysDir.list() != null && mysqlSysDir.list().length > 0) {
            LogManager.debug("Data directory '" + dataDir.getPath() + "' is already initialized.");
            return;
        }

        LogManager.debug("Initializing new MariaDB data directory at: " + dataDir.getAbsolutePath());
        dataDir.mkdirs();

        String ext = BinaryManager.isWindows() ? ".exe" : "";
        File binDir = new File(binariesDir, "bin");
        File scriptsDir = new File(binariesDir, "scripts");

        if (BinaryManager.isWindows()) {
            for (String exeName : new String[] { "mysql_install_db.exe", "mariadb-install-db.exe" }) {
                File installer = new File(binDir, exeName);
                if (installer.exists()) {
                    ProcessBuilder pb = new ProcessBuilder(
                            installer.getAbsolutePath(),
                            "--datadir=" + dataDir.getCanonicalPath());
                    pb.directory(binariesDir.getAbsoluteFile());
                    BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                    pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                    pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                    Process p = pb.start();
                    boolean finished = p.waitFor(120, TimeUnit.SECONDS);
                    if (!finished) {
                        p.destroyForcibly();
                        throw new RuntimeException("Windows DB initialization timed out.");
                    }
                    if (new File(dataDir, "mysql").isDirectory()) {
                        return;
                    }
                    throw new RuntimeException("Windows DB installer exited with code " + p.exitValue());
                }
            }
        }

        String[] relCandidates = {
                "./scripts/mariadb-install-db" + ext,
                "./bin/mariadb-install-db" + ext,
                "./scripts/mysql_install_db" + ext,
                "./bin/mysql_install_db" + ext
        };
        for (String relCandidate : relCandidates) {
            File candidate = new File(binariesDir, relCandidate.substring(2));
            if (candidate.exists()) {
                LogManager.debug("Running POSIX DB installer: " + candidate.getAbsolutePath());
                ProcessBuilder pb = new ProcessBuilder(
                        relCandidate,
                        "--no-defaults",
                        "--force",
                        "--skip-name-resolve",
                        "--auth-root-authentication-method=normal",
                        "--datadir=" + dataDir.getAbsolutePath(),
                        "--basedir=.");
                pb.directory(binariesDir.getAbsoluteFile());
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                Process p = pb.start();
                boolean finished = p.waitFor(120, TimeUnit.SECONDS);
                if (!finished) {
                    p.destroyForcibly();
                }
                if (new File(dataDir, "mysql").isDirectory()) {
                    LogManager.debug("POSIX DB initialization completed successfully.");
                    return;
                }
            }
        }

        File mysqld = new File(binDir, "mariadbd" + ext);
        if (!mysqld.exists()) {
            mysqld = new File(binDir, "mysqld" + ext);
        }
        LogManager.debug("Running fallback initialization via: " + mysqld.getAbsolutePath() + " --initialize-insecure");
        ProcessBuilder pb = new ProcessBuilder(
                mysqld.getAbsolutePath(),
                "--no-defaults",
                "--initialize-insecure",
                "--datadir=" + dataDir.getAbsolutePath(),
                "--basedir=" + binariesDir.getAbsolutePath());
        pb.directory(binariesDir.getAbsoluteFile());
        BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
        pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process p = pb.start();
        boolean finished = p.waitFor(120, TimeUnit.SECONDS);
        if (!finished) {
            p.destroyForcibly();
        }
        if (!new File(dataDir, "mysql").isDirectory()) {
            throw new RuntimeException("Database initialization failed for " + dataDir.getName());
        }
    }

    private void executeSqlSecurely(String host, int port, String sql, String adminUser, char[] password)
            throws Exception {
        String osExt = BinaryManager.isWindows() ? ".exe" : "";
        File mysqlExe = new File(new File(binariesDir, "bin"), "mariadb" + osExt);
        if (!mysqlExe.exists()) {
            mysqlExe = new File(new File(binariesDir, "bin"), "mysql" + osExt);
        }
        if (!mysqlExe.exists()) {
            throw new IllegalStateException("Could not find mariadb/mysql client binary in " + binariesDir);
        }
        File myCnf = File.createTempFile("dbc_sql", ".cnf");
        myCnf.setReadable(false, false);
        myCnf.setReadable(true, true);
        myCnf.deleteOnExit();
        try {
            try (FileOutputStream fos = new FileOutputStream(myCnf)) {
                fos.write("[client]\n".getBytes(StandardCharsets.UTF_8));
                if (password != null && password.length > 0) {
                    fos.write("password=\"".getBytes(StandardCharsets.UTF_8));
                    String escapedPw = new String(password)
                            .replace("\\", "\\\\")
                            .replace("\"", "\\\"");
                    byte[] pwBytes = escapedPw.getBytes(StandardCharsets.UTF_8);
                    fos.write(pwBytes);
                    fos.write("\"\n".getBytes(StandardCharsets.UTF_8));
                    Arrays.fill(pwBytes, (byte) 0);
                }
            }
            List<String> cmd = new ArrayList<>();
            cmd.add(mysqlExe.getAbsolutePath());
            cmd.add("--defaults-file=" + myCnf.getAbsolutePath());
            cmd.add("--protocol=tcp");
            cmd.add("-h");
            cmd.add(host);
            cmd.add("-P");
            cmd.add(String.valueOf(port));
            cmd.add("-u");
            cmd.add(adminUser);
            cmd.add("-e");
            cmd.add(sql);

            ProcessBuilder pb = new ProcessBuilder(cmd);
            BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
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
        if (stopping) {
            return false;
        }
        if (isRunning(name)) {
            System.out.println("Database " + name + " is already running.");
            return true;
        }
        activeProcesses.remove(name);
        activeConfigs.remove(name);

        if (config == null) {
            System.err.println("Database configuration for '" + name + "' is missing.");
            return false;
        }
        if (!name.matches("^[a-zA-Z0-9_-]+$")) {
            System.err.println("Invalid database name: '" + name
                    + "'. Only alphanumeric characters, hyphens, and underscores are allowed.");
            return false;
        }
        if (config.getPort() <= 0 || config.getPort() > 65535) {
            System.err.println("Invalid port for database '" + name + "': " + config.getPort());
            return false;
        }
        for (Map.Entry<String, DatabaseConfig> entry : activeConfigs.entrySet()) {
            if (!entry.getKey().equals(name) && entry.getValue().getPort() == config.getPort()) {
                System.err.println("Failed to start database " + name + ": Port " + config.getPort()
                        + " is already in use by active database '" + entry.getKey() + "'.");
                return false;
            }
        }

        try {
            System.out.println("Starting database: " + name + " on port " + config.getPort() + "...");
            if (activeProcesses.isEmpty()) {
                if (!BinaryManager.ensureBinaries(binariesDir)) {
                    return false;
                }
            }
            BinaryManager.ensureExecutablePermissions(binariesDir);

            String bindIp = config.getIp() != null && !config.getIp().isEmpty() ? config.getIp() : "127.0.0.1";
            if (!bindIp.matches("^[a-zA-Z0-9.:_-]+$") && !bindIp.equals("%")) {
                throw new IllegalArgumentException("Invalid IP address or hostname in config.");
            }
            String connectHost = resolveConnectHost(bindIp);

            if (isPortOpen(connectHost, config.getPort(), 500)) {
                System.err.println("Failed to start database " + name + ": Port " + config.getPort()
                        + " is already in use on " + connectHost + ".");
                return false;
            }

            File dataDir = new File(databasesDir, name);
            initializeDataDirIfNeeded(dataDir);

            String ext = BinaryManager.isWindows() ? ".exe" : "";
            File binDir = new File(binariesDir, "bin");
            File mysqld = new File(binDir, "mariadbd" + ext);
            if (!mysqld.exists()) {
                mysqld = new File(binDir, "mysqld" + ext);
            }
            if (!mysqld.exists()) {
                throw new IllegalStateException("Could not find mariadbd or mysqld in " + binDir.getAbsolutePath());
            }

            File pidFile = new File(dataDir, "mysql.pid");
            File errLogFile = new File(dataDir, "mariadb_error.log");

            List<String> cmd = new ArrayList<>();
            cmd.add(mysqld.getAbsolutePath());
            cmd.add("--no-defaults");
            cmd.add("--basedir=" + binariesDir.getAbsolutePath());
            cmd.add("--datadir=" + dataDir.getAbsolutePath());
            cmd.add("--port=" + config.getPort());
            cmd.add("--pid-file=" + pidFile.getAbsolutePath());
            cmd.add("--max_allowed_packet=64M");
            cmd.add("--max-connect-errors=1000000");
            cmd.add("--console");

            if (!BinaryManager.isWindows()) {
                File tmpDir = new File(System.getProperty("java.io.tmpdir", "/tmp"));
                File socketFile = new File(tmpDir, "dbc_" + config.getPort() + "_" + name + ".sock");
                cmd.add("--socket=" + socketFile.getAbsolutePath());
            }
            if (!bindIp.equals("%")) {
                cmd.add("--bind-address=" + bindIp);
            }

            LogManager.debug("Launching MariaDB daemon for '" + name + "' at " + dataDir.getAbsolutePath());
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.directory(binariesDir.getAbsoluteFile());
            BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
            pb.redirectOutput(errLogFile);
            pb.redirectErrorStream(true);
            Process proc = pb.start();

            boolean started = false;
            for (int i = 0; i < 60; i++) {
                if (!proc.isAlive()) {
                    break;
                }
                if (checkDatabaseResponsiveOnce(config) && proc.isAlive()) {
                    started = true;
                    break;
                }
                Thread.sleep(500);
            }

            if (!started) {
                proc.destroyForcibly();
                String details = "";
                if (errLogFile.exists()) {
                    try {
                        List<String> lines = Files.readAllLines(errLogFile.toPath(), StandardCharsets.UTF_8);
                        if (!lines.isEmpty()) {
                            int from = Math.max(0, lines.size() - 8);
                            details = "\n" + String.join("\n", lines.subList(from, lines.size()));
                        }
                    } catch (Exception ignored) {
                    }
                }
                throw new RuntimeException(
                        "Database process for " + name + " failed to start on port " + config.getPort() + details);
            }

            if (!config.getUsername().matches("^[a-zA-Z0-9_]+$")) {
                proc.destroyForcibly();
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
                for (String host : new String[] { grantHost, "127.0.0.1", "localhost" }) {
                    sqlBuilder.append("CREATE USER IF NOT EXISTS '").append(safeUser).append("'@'").append(host)
                            .append("' IDENTIFIED BY '").append(safePass).append("'; ");
                    sqlBuilder.append("GRANT ALL PRIVILEGES ON `").append(name).append("`.* TO '").append(safeUser)
                            .append("'@'").append(host).append("'; ");
                    sqlBuilder.append("ALTER USER IF EXISTS '").append(safeUser).append("'@'").append(host)
                            .append("' IDENTIFIED BY '").append(safePass).append("'; ");
                    sqlBuilder.append("GRANT RELOAD, SHUTDOWN, LOCK TABLES, PROCESS, SUPER, BINLOG MONITOR ON *.* TO '")
                            .append(safeUser).append("'@'").append(host).append("'; ");
                }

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
                char[] prevPassword = lastKnownPasswords.get(name);
                List<char[]> passList = new ArrayList<>();
                passList.add(null);
                if (prevPassword != null && prevPassword.length > 0) {
                    passList.add(prevPassword);
                }
                if (configuredPassword != null) {
                    passList.add(configuredPassword);
                }

                String sysUser = System.getProperty("user.name", "root");
                String[] adminCandidates = BinaryManager.isWindows()
                        ? new String[] { "root", safeUser }
                        : new String[] { sysUser, "root", safeUser };

                boolean privilegesUpdated = false;
                Exception lastException = null;
                outer: for (String adminUser : adminCandidates) {
                    for (char[] pass : passList) {
                        try {
                            executeSqlSecurely(connectHost, config.getPort(), sql, adminUser, pass);
                            LogManager.debug("Privileges configured for '" + name + "' using user '" + adminUser + "'");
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
                if (configuredPassword != null) {
                    lastKnownPasswords.put(name, Arrays.copyOf(configuredPassword, configuredPassword.length));
                }
            } catch (Exception e) {
                System.err.println(
                        "Warning: Failed to update user privileges. If you changed the password in config, you might need to update it manually in the database.");
            }

            activeProcesses.put(name, proc);
            activeConfigs.put(name, config);
            System.out.println("Database " + name + " successfully started!");
            return true;
        } catch (Exception e) {
            System.err.println("Failed to start database " + name + ": " + e.getMessage());
            return false;
        }
    }

    public synchronized void stopDatabase(String name) {
        if (!activeProcesses.containsKey(name)) {
            System.out.println("Database " + name + " is not running (already stopped).");
            return;
        }
        Process proc = activeProcesses.remove(name);
        DatabaseConfig config = activeConfigs.remove(name);
        if (proc != null) {
            try {
                System.out.println("Stopping database: " + name + "...");
                if (config != null && proc.isAlive()) {
                    String connectHost = resolveConnectHost(config.getIp());
                    String osExt = BinaryManager.isWindows() ? ".exe" : "";
                    File mysqladmin = new File(new File(binariesDir, "bin"), "mysqladmin" + osExt);
                    if (!mysqladmin.exists()) {
                        mysqladmin = new File(new File(binariesDir, "bin"), "mariadb-admin" + osExt);
                    }
                    if (mysqladmin.exists()) {
                        File myCnf = File.createTempFile("myadmin", ".cnf");
                        myCnf.setReadable(false, false);
                        myCnf.setReadable(true, true);
                        myCnf.deleteOnExit();
                        try {
                            try (FileOutputStream fos = new FileOutputStream(myCnf)) {
                                fos.write("[client]\n".getBytes(StandardCharsets.UTF_8));
                                if (config.getPassword() != null && config.getPassword().length > 0) {
                                    fos.write("password=\"".getBytes(StandardCharsets.UTF_8));
                                    String escapedPw = new String(config.getPassword())
                                            .replace("\\", "\\\\")
                                            .replace("\"", "\\\"");
                                    byte[] pwBytes = escapedPw.getBytes(StandardCharsets.UTF_8);
                                    fos.write(pwBytes);
                                    fos.write("\"\n".getBytes(StandardCharsets.UTF_8));
                                    Arrays.fill(pwBytes, (byte) 0);
                                }
                            }
                            LogManager.debug("Sending graceful shutdown to '" + name + "' via mysqladmin on port "
                                    + config.getPort());
                            ProcessBuilder pb = new ProcessBuilder(
                                    mysqladmin.getAbsolutePath(),
                                    "--defaults-file=" + myCnf.getAbsolutePath(),
                                    "--protocol=tcp",
                                    "-u", config.getUsername().isEmpty() ? "root" : config.getUsername(),
                                    "--port=" + config.getPort(),
                                    "-h", connectHost,
                                    "shutdown");
                            BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                            Process p = pb.start();
                            if (!p.waitFor(10, TimeUnit.SECONDS)) {
                                p.destroyForcibly();
                            }
                        } finally {
                            myCnf.delete();
                        }
                    } else {
                        try {
                            executeSqlSecurely(connectHost, config.getPort(), "SHUTDOWN;",
                                    config.getUsername().isEmpty() ? "root" : config.getUsername(),
                                    config.getPassword());
                        } catch (Exception ignored) {
                        }
                    }
                    proc.waitFor(10, TimeUnit.SECONDS);
                }
                if (proc.isAlive()) {
                    proc.destroy();
                    if (!proc.waitFor(10, TimeUnit.SECONDS)) {
                        proc.destroyForcibly();
                        proc.waitFor(5, TimeUnit.SECONDS);
                    }
                }
                if (!BinaryManager.isWindows() && config != null) {
                    File tmpDir = new File(System.getProperty("java.io.tmpdir", "/tmp"));
                    File socketFile = new File(tmpDir, "dbc_" + config.getPort() + "_" + name + ".sock");
                    socketFile.delete();
                }
                System.out.println("Database " + name + " stopped.");
            } catch (Exception e) {
                proc.destroyForcibly();
                System.err.println("Failed to stop database " + name + ": " + e.getMessage());
            }
        }
    }

    public synchronized void stopAll() {
        stopping = true;
        watchdogExecutor.shutdownNow();
        for (String name : new ArrayList<>(activeProcesses.keySet())) {
            stopDatabase(name);
        }
    }
}
