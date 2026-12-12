package com.villagev.studio.dbc.core;

import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.io.RandomAccessFile;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;

public class DatabaseManager {
    private static final long MAX_ERROR_LOG_BYTES = 10L * 1024L * 1024L;
    public static final String INIT_MARKER_NAME = ".dbc_initializing";

    private final Map<String, Process> activeProcesses = new ConcurrentHashMap<>();
    private final Map<String, DatabaseConfig> activeConfigs = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Object> dbLocks = new ConcurrentHashMap<>();
    private final Object portCheckLock = new Object();
    private final Map<Integer, String> startingPorts = new ConcurrentHashMap<>();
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
        SecurityUtils.secureDirectory(databasesDir.toPath());
        this.binariesDir = BinaryManager.resolveBinariesDir(new File("mariaDB_binaries"));
        BinaryManager.ensureBinaries(this.binariesDir);
        cleanupZombies();
        startWatchdog();
    }

    public DatabaseManager(AppConfig appConfig) {
        this();
    }

    public static String normalizeBindAddress(String configuredIp) {
        if (configuredIp == null || configuredIp.isBlank()) {
            return "127.0.0.1";
        }
        String ip = configuredIp.trim();
        if (ip.startsWith("[") && ip.endsWith("]") && ip.length() > 2) {
            ip = ip.substring(1, ip.length() - 1).trim();
        }
        return ip.isEmpty() ? "127.0.0.1" : ip;
    }

    public static String resolveConnectHost(String configuredIp) {
        String ip = normalizeBindAddress(configuredIp);
        if (ip.equals("0.0.0.0") || ip.equals("%") || ip.equals("localhost") || ip.equals("127.0.0.1")) {
            return "127.0.0.1";
        }
        if (ip.equals("::") || ip.equals("::1")) {
            return "::1";
        }
        return ip;
    }

    private void cleanupZombies() {
        String exactBinPath = binariesDir.getAbsolutePath().replace("\\", "/").toLowerCase(Locale.ROOT);
        String exactDataPath = databasesDir.getAbsolutePath().replace("\\", "/").toLowerCase(Locale.ROOT);
        LogManager.debug("Scanning for orphaned database processes matching: " + exactDataPath);
        ProcessHandle.allProcesses().forEach(p -> {
            p.info().command().ifPresent(cmd -> {
                String normalizedCmd = cmd.replace("\\", "/").toLowerCase(Locale.ROOT);
                boolean isDbBinary = normalizedCmd.endsWith("/mysqld")
                        || normalizedCmd.endsWith("/mysqld.exe")
                        || normalizedCmd.endsWith("/mariadbd")
                        || normalizedCmd.endsWith("/mariadbd.exe");
                String cmdLine = p.info().commandLine().orElse("").replace("\\", "/").toLowerCase(Locale.ROOT);
                boolean matchesOurData = cmdLine.contains(exactDataPath + "/")
                        || cmdLine.contains(exactDataPath + " ")
                        || cmdLine.endsWith(exactDataPath);
                boolean matchesOurBin = cmdLine.isEmpty() && (normalizedCmd.contains(exactBinPath + "/")
                        || normalizedCmd.equals(exactBinPath));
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

    public static boolean isPortOpen(String host, int port, int timeoutMs) {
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
                    Object dbLock = dbLocks.computeIfAbsent(name, k -> new Object());
                    synchronized (dbLock) {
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
                        } catch (IOException ioEx) {
                            System.err.println("[DatabaseManager] Warning: failed to copy recovered file '"
                                    + src + "': " + ioEx.getMessage());
                        }
                    });
                }
            } catch (Exception e) {
                System.err.println("[DatabaseManager] Warning: failed to recover misplaced data dir: " + e.getMessage());
            }
        }
    }

    private static void cleanPartialInitDir(Path dataDir) throws IOException {
        if (!Files.isDirectory(dataDir)) {
            return;
        }
        try (var stream = Files.walk(dataDir)) {
            stream.sorted(java.util.Comparator.reverseOrder())
                    .filter(p -> !p.equals(dataDir))
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        }
    }

    private void initializeDataDirIfNeeded(File dataDir) throws Exception {
        recoverMisplacedDataDirIfNeeded(dataDir);
        Path initMarker = dataDir.toPath().resolve(INIT_MARKER_NAME);
        if (Files.exists(initMarker)) {
            System.out.println("[DatabaseManager] Detected incomplete initialization for '" + dataDir.getName()
                    + "' from an unexpected interruption. Cleaning up and re-initializing...");
            cleanPartialInitDir(dataDir.toPath());
        }

        File mysqlSysDir = new File(dataDir, "mysql");
        if (mysqlSysDir.isDirectory() && mysqlSysDir.list() != null && mysqlSysDir.list().length > 0) {
            LogManager.debug("Data directory '" + dataDir.getPath() + "' is already initialized.");
            return;
        }

        LogManager.debug("Initializing new MariaDB data directory at: " + dataDir.getAbsolutePath());
        dataDir.mkdirs();
        SecurityUtils.secureDirectory(dataDir.toPath());
        Files.writeString(initMarker, "initializing\n", StandardCharsets.UTF_8);
        SecurityUtils.secureFile(initMarker);

        runDbInstaller(dataDir);
        if (new File(dataDir, "mysql").isDirectory()) {
            Files.deleteIfExists(initMarker);
        }
    }

    private void runDbInstaller(File dataDir) throws Exception {
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        File binDir = new File(binariesDir, "bin");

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
        Path myCnf = SecurityUtils.createSecureTempFile("dbc_sql_", ".cnf");
        try {
            SecurityUtils.writeMyCnf(myCnf, password);
            List<String> cmd = new ArrayList<>();
            cmd.add(mysqlExe.getAbsolutePath());
            cmd.add("--defaults-file=" + myCnf.toAbsolutePath());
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
            Files.deleteIfExists(myCnf);
        }
    }

    static void writeBootstrapSql(Appendable out, String dbName, String safeUser, char[] password, String cleanBindIp)
            throws IOException {
        char[] safePassword = (password != null) ? password : new char[0];
        String sysUser = System.getProperty("user.name", "root");
        String localHostname = "";
        try {
            localHostname = InetAddress.getLocalHost().getHostName();
        } catch (Exception ignored) {
        }
        String grantHost = (cleanBindIp.equals("0.0.0.0") || cleanBindIp.equals("%") || cleanBindIp.equals("::"))
                ? "%"
                : cleanBindIp;

        // First statement must flush privileges to exit --bootstrap skip-grant-tables mode.
        out.append("FLUSH PRIVILEGES;\n");
        out.append("CREATE DATABASE IF NOT EXISTS `");
        out.append(dbName);
        out.append("`;\n");

        out.append("DROP USER IF EXISTS ''@'localhost';\n");
        out.append("DROP USER IF EXISTS ''@'%';\n");
        if (!localHostname.isBlank()) {
            out.append("DROP USER IF EXISTS ''@'");
            SecurityUtils.appendSqlEscaped(out, localHostname.toCharArray());
            out.append("';\n");
        }
        out.append("DELETE FROM mysql.global_priv WHERE User='';\n");
        if (!localHostname.isBlank()
                && !localHostname.equals("localhost")
                && !localHostname.equals("127.0.0.1")
                && !localHostname.equals("::1")) {
            out.append("DROP USER IF EXISTS 'root'@'");
            SecurityUtils.appendSqlEscaped(out, localHostname.toCharArray());
            out.append("';\n");
        }
        out.append("DELETE FROM mysql.global_priv WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');\n");
        if (!sysUser.equalsIgnoreCase("root") && !sysUser.equalsIgnoreCase(safeUser)) {
            out.append("DROP USER IF EXISTS '");
            SecurityUtils.appendSqlEscaped(out, sysUser.toCharArray());
            out.append("'@'localhost';\n");
            out.append("DELETE FROM mysql.global_priv WHERE User='");
            SecurityUtils.appendSqlEscaped(out, sysUser.toCharArray());
            out.append("';\n");
        }
        out.append("FLUSH PRIVILEGES;\n");

        Set<String> rootAdminHosts = new LinkedHashSet<>();
        rootAdminHosts.add("localhost");
        rootAdminHosts.add("127.0.0.1");
        rootAdminHosts.add("::1");
        if (!cleanBindIp.equals("0.0.0.0") && !cleanBindIp.equals("%") && !cleanBindIp.equals("::")) {
            rootAdminHosts.add(cleanBindIp);
        }
        for (String h : rootAdminHosts) {
            writeUserCredentials(out, "root", h, safePassword);
            out.append("GRANT ALL PRIVILEGES ON *.* TO 'root'@'");
            SecurityUtils.appendSqlEscaped(out, h.toCharArray());
            out.append("' WITH GRANT OPTION;\n");
        }

        if (safeUser.equalsIgnoreCase("root")) {
            if (grantHost.equals("%")) {
                writeUserCredentials(out, "root", "%", safePassword);
                out.append("GRANT ALL PRIVILEGES ON `");
                out.append(dbName);
                out.append("`.* TO 'root'@'%';\n");
            }
        } else {
            Set<String> appHosts = new LinkedHashSet<>();
            appHosts.add(grantHost);
            appHosts.add("127.0.0.1");
            appHosts.add("localhost");
            appHosts.add("::1");
            for (String h : appHosts) {
                writeUserCredentials(out, safeUser, h, safePassword);
                out.append("GRANT ALL PRIVILEGES ON `");
                out.append(dbName);
                out.append("`.* TO '");
                out.append(safeUser);
                out.append("'@'");
                SecurityUtils.appendSqlEscaped(out, h.toCharArray());
                out.append("';\n");
            }
        }
        out.append("FLUSH PRIVILEGES;\n");
    }

    private void applyBootstrapSql(
            File dataDir, File mysqld, String dbName, String safeUser, char[] password, String cleanBindIp)
            throws IOException, InterruptedException {
        List<String> cmd = List.of(
                mysqld.getAbsolutePath(),
                "--no-defaults",
                "--basedir=" + binariesDir.getAbsolutePath(),
                "--datadir=" + dataDir.getAbsolutePath(),
                "--bootstrap");
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(binariesDir.getAbsoluteFile());
        pb.environment().put("TZ", TimeZone.getDefault().getID());
        BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
        pb.redirectErrorStream(true);
        Process proc = pb.start();

        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        Thread drainThread = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream is = proc.getInputStream()) {
                int read;
                while ((read = is.read(buf)) != -1) {
                    if (captured.size() < 65536) {
                        captured.write(buf, 0, Math.min(read, 65536 - captured.size()));
                    }
                }
            } catch (IOException ignored) {
            }
        }, "dbc-bootstrap-drain");
        drainThread.setDaemon(true);
        drainThread.start();

        try (BufferedWriter w = new BufferedWriter(
                new OutputStreamWriter(proc.getOutputStream(), StandardCharsets.UTF_8))) {
            writeBootstrapSql(w, dbName, safeUser, password, cleanBindIp);
        }

        boolean finished = proc.waitFor(30, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            drainThread.join(1000);
            throw new RuntimeException("MariaDB bootstrap timed out for database " + dbName);
        }
        drainThread.join(2000);

        if (proc.exitValue() != 0) {
            String details = captured.toString(StandardCharsets.UTF_8).trim();
            throw new RuntimeException(
                    "MariaDB bootstrap failed (exit " + proc.exitValue() + ") for " + dbName
                            + (details.isEmpty() ? "" : ": " + details));
        }
    }

    private static void writeUserCredentials(Appendable out, String user, String host, char[] password)
            throws IOException {
        out.append("CREATE USER IF NOT EXISTS '");
        out.append(user);
        out.append("'@'");
        SecurityUtils.appendSqlEscaped(out, host.toCharArray());
        out.append("' IDENTIFIED BY '");
        SecurityUtils.appendSqlEscaped(out, password);
        out.append("';\n");

        out.append("ALTER USER IF EXISTS '");
        out.append(user);
        out.append("'@'");
        SecurityUtils.appendSqlEscaped(out, host.toCharArray());
        out.append("' IDENTIFIED BY '");
        SecurityUtils.appendSqlEscaped(out, password);
        out.append("';\n");
    }

    private File prepareErrorLogFile(File dataDir) {
        File errLogFile = new File(dataDir, "mariadb_error.log");
        try {
            if (errLogFile.exists() && errLogFile.length() > MAX_ERROR_LOG_BYTES) {
                File oldLog = new File(dataDir, "mariadb_error.log.old");
                Files.move(errLogFile.toPath(), oldLog.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
            if (!errLogFile.exists()) {
                errLogFile.createNewFile();
            }
            SecurityUtils.secureFile(errLogFile.toPath());
        } catch (Exception ignored) {
        }
        return errLogFile;
    }

    private String readTailFromOffset(File logFile, long offset) {
        if (!logFile.exists()) {
            return "";
        }
        try (RandomAccessFile raf = new RandomAccessFile(logFile, "r")) {
            long len = raf.length();
            if (len <= offset) {
                return "";
            }
            long start = Math.max(offset, len - 8192L);
            raf.seek(start);
            byte[] buf = new byte[(int) (len - start)];
            raf.readFully(buf);
            String chunk = new String(buf, StandardCharsets.UTF_8).trim();
            if (chunk.isEmpty()) {
                return "";
            }
            String[] lines = chunk.split("\\R");
            int from = Math.max(0, lines.length - 8);
            StringBuilder sb = new StringBuilder("\n");
            for (int i = from; i < lines.length; i++) {
                if (i > from) {
                    sb.append('\n');
                }
                sb.append(lines[i]);
            }
            return sb.toString();
        } catch (Exception ignored) {
            return "";
        }
    }

    public boolean startDatabase(String name, DatabaseConfig config) {
        Object dbLock = dbLocks.computeIfAbsent(name, k -> new Object());
        synchronized (dbLock) {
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
            String safeUser = (config.getUsername() == null || config.getUsername().isEmpty())
                    ? "root"
                    : config.getUsername();
            if (!safeUser.matches("^[a-zA-Z0-9_]+$")) {
                System.err.println("Invalid username for database '" + name
                        + "': must only contain alphanumeric characters and underscores.");
                return false;
            }

            boolean portReserved = false;
            synchronized (portCheckLock) {
                for (Map.Entry<String, DatabaseConfig> entry : activeConfigs.entrySet()) {
                    if (!entry.getKey().equals(name) && entry.getValue().getPort() == config.getPort()) {
                        System.err.println("Failed to start database " + name + ": Port " + config.getPort()
                                + " is already in use by active database '" + entry.getKey() + "'.");
                        return false;
                    }
                }
                String startingOwner = startingPorts.get(config.getPort());
                if (startingOwner != null && !startingOwner.equals(name)) {
                    System.err.println("Failed to start database " + name + ": Port " + config.getPort()
                            + " is already being claimed by '" + startingOwner + "'.");
                    return false;
                }
                startingPorts.put(config.getPort(), name);
                portReserved = true;
            }

            try {
                System.out.println("Starting database: " + name + " on port " + config.getPort() + "...");
                synchronized (portCheckLock) {
                    if (activeProcesses.isEmpty()) {
                        if (!BinaryManager.ensureBinaries(binariesDir)) {
                            return false;
                        }
                    }
                    BinaryManager.ensureExecutablePermissions(binariesDir);
                }

                String cleanBindIp = normalizeBindAddress(config.getIp());
                if (!cleanBindIp.matches("^[a-zA-Z0-9.:_-]+$") && !cleanBindIp.equals("%")) {
                    throw new IllegalArgumentException("Invalid IP address or hostname in config.");
                }
                String connectHost = resolveConnectHost(cleanBindIp);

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

                applyBootstrapSql(dataDir, mysqld, name, safeUser, config.getPassword(), cleanBindIp);

                File pidFile = new File(dataDir, "mysql.pid");
                File errLogFile = prepareErrorLogFile(dataDir);
                long logOffset = errLogFile.exists() ? errLogFile.length() : 0L;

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
                    Path socketPath = SecurityUtils.resolveUnixSocketPath(config.getPort(), name);
                    cmd.add("--socket=" + socketPath.toAbsolutePath());
                }
                if (!cleanBindIp.equals("%")) {
                    cmd.add("--bind-address=" + cleanBindIp);
                }

                LogManager.debug("Launching MariaDB daemon for '" + name + "' at " + dataDir.getAbsolutePath());
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.directory(binariesDir.getAbsoluteFile());
                pb.environment().put("TZ", TimeZone.getDefault().getID());
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                pb.redirectOutput(ProcessBuilder.Redirect.appendTo(errLogFile));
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
                    String details = readTailFromOffset(errLogFile, logOffset);
                    throw new RuntimeException(
                            "Database process for " + name + " failed to start on port " + config.getPort()
                                    + details);
                }

                synchronized (portCheckLock) {
                    activeProcesses.put(name, proc);
                    activeConfigs.put(name, config);
                }
                System.out.println("Database " + name + " successfully started!");
                return true;
            } catch (Exception e) {
                System.err.println("Failed to start database " + name + ": " + e.getMessage());
                return false;
            } finally {
                if (portReserved) {
                    startingPorts.remove(config.getPort(), name);
                }
            }
        }
    }

    public void stopDatabase(String name) {
        Object dbLock = dbLocks.computeIfAbsent(name, k -> new Object());
        synchronized (dbLock) {
            Process proc;
            DatabaseConfig config;
            synchronized (portCheckLock) {
                if (!activeProcesses.containsKey(name)) {
                    System.out.println("Database " + name + " is not running (already stopped).");
                    return;
                }
                proc = activeProcesses.remove(name);
                config = activeConfigs.remove(name);
            }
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
                            Path myCnf = SecurityUtils.createSecureTempFile("myadmin_", ".cnf");
                            try {
                                SecurityUtils.writeMyCnf(myCnf, config.getPassword());
                                LogManager.debug("Sending graceful shutdown to '" + name + "' via mysqladmin on port "
                                        + config.getPort());
                                ProcessBuilder pb = new ProcessBuilder(
                                        mysqladmin.getAbsolutePath(),
                                        "--defaults-file=" + myCnf.toAbsolutePath(),
                                        "--protocol=tcp",
                                        "-u", "root",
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
                                Files.deleteIfExists(myCnf);
                            }
                        } else {
                            try {
                                executeSqlSecurely(connectHost, config.getPort(), "SHUTDOWN;",
                                        "root", config.getPassword());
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
                        try {
                            Path socketPath = SecurityUtils.resolveUnixSocketPath(config.getPort(), name);
                            Files.deleteIfExists(socketPath);
                        } catch (Exception ignored) {
                        }
                    }
                    System.out.println("Database " + name + " stopped.");
                } catch (Exception e) {
                    proc.destroyForcibly();
                    System.err.println("Failed to stop database " + name + ": " + e.getMessage());
                }
            }
        }
    }

    public void stopAll() {
        stopping = true;
        watchdogExecutor.shutdownNow();
        for (String name : new ArrayList<>(activeProcesses.keySet())) {
            stopDatabase(name);
        }
    }
}
