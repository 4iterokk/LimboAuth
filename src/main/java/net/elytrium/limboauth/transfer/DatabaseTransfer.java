/*
 * Copyright (C) 2021 - 2025 Elytrium
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package net.elytrium.limboauth.transfer;

import com.j256.ormlite.dao.CloseableIterator;
import com.j256.ormlite.dao.Dao;
import com.j256.ormlite.dao.DaoManager;
import com.j256.ormlite.support.ConnectionSource;
import com.j256.ormlite.table.TableUtils;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.dependencies.DatabaseLibrary;
import net.elytrium.limboauth.model.RegisteredPlayer;

/**
 * Copies {@link RegisteredPlayer} rows between two databases of any supported storage type.
 */
public final class DatabaseTransfer {

  public static final Set<DatabaseLibrary> SUPPORTED_TYPES = EnumSet.of(
      DatabaseLibrary.H2, DatabaseLibrary.MYSQL, DatabaseLibrary.MARIADB, DatabaseLibrary.POSTGRESQL, DatabaseLibrary.SQLITE
  );

  private static final long PROGRESS_INTERVAL_MILLIS = 3000L;

  private final LimboAuth plugin;
  private final AtomicBoolean running = new AtomicBoolean();

  public DatabaseTransfer(LimboAuth plugin) {
    this.plugin = plugin;
  }

  public static String supportedTypesString() {
    return SUPPORTED_TYPES.stream().map(type -> type.name().toLowerCase(Locale.ROOT)).collect(Collectors.joining(", "));
  }

  public boolean tryLock() {
    return this.running.compareAndSet(false, true);
  }

  public void unlock() {
    this.running.set(false);
  }

  /**
   * The database the plugin is currently using ("database" section).
   */
  public Endpoint activeEndpoint() {
    Settings.DATABASE config = Settings.IMP.DATABASE;
    Path dir = this.plugin.getDataDirectory().toAbsolutePath();
    String jdbc = config.STORAGE_TYPE.getJdbcString(dir, config.HOSTNAME, config.DATABASE + config.CONNECTION_PARAMETERS, null);
    return new Endpoint(config.STORAGE_TYPE, jdbc, config.USER, config.PASSWORD, config.DATABASE,
        describe(config.STORAGE_TYPE, jdbc, config.HOSTNAME, config.DATABASE), true);
  }

  /**
   * The database from the "database-transfer" section.
   *
   * @param typeOverride storage type to use instead of the configured one, may be null.
   */
  public Endpoint transferEndpoint(DatabaseLibrary typeOverride) {
    Settings.DATABASE_TRANSFER config = Settings.IMP.DATABASE_TRANSFER;
    DatabaseLibrary type = typeOverride == null ? config.STORAGE_TYPE : typeOverride;
    Path dir = this.plugin.getDataDirectory().toAbsolutePath();
    String jdbc = type.getJdbcString(dir, config.HOSTNAME, config.DATABASE + config.CONNECTION_PARAMETERS, config.FILE_NAME);
    return new Endpoint(type, jdbc, config.USER, config.PASSWORD, config.DATABASE,
        describe(type, jdbc, config.HOSTNAME, config.DATABASE), false);
  }

  /**
   * Counts accounts in the given database, -1 if there is no accounts table.
   */
  public long count(Endpoint endpoint) throws Exception {
    if (endpoint.isMissingFile()) {
      return -1;
    }

    ConnectionSource source = this.open(endpoint);
    Dao<RegisteredPlayer, String> dao = null;
    try {
      dao = this.dao(endpoint, source);
      return dao.isTableExists() ? dao.countOf() : -1;
    } finally {
      this.close(endpoint, source, dao);
    }
  }

  public Result transfer(Endpoint from, Endpoint to, Mode mode, int batchSize, ProgressListener listener) throws Exception {
    if (from.isSameDatabase(to)) {
      throw new IllegalArgumentException("source and target are the same database");
    }

    if (from.isMissingFile()) {
      // Connecting would silently create an empty database file.
      throw new IllegalStateException("source database file " + from.display() + " does not exist");
    }

    long startTime = System.currentTimeMillis();
    ConnectionSource sourceConnection = null;
    Dao<RegisteredPlayer, String> sourceDao = null;
    try {
      sourceConnection = this.open(from);
      sourceDao = this.dao(from, sourceConnection);
      if (!sourceDao.isTableExists()) {
        throw new IllegalStateException("source database " + from.display() + " has no " + sourceDao.getTableInfo().getTableName() + " table");
      }

      if (!from.active()) {
        // Old LimboAuth databases may miss some columns, ORM would fail to read them.
        this.plugin.migrateDb(sourceDao, from.type(), from.database());
      }

      long total = sourceDao.countOf();
      try (CloseableIterator<RegisteredPlayer> iterator = sourceDao.iterator()) {
        return this.write(to, mode, batchSize, iterator, total, listener, startTime);
      }
    } finally {
      this.close(from, sourceConnection, sourceDao);
    }
  }

  /**
   * Copies accounts from an SQL dump of the LimboAuth AUTH table. The file is parsed, not executed.
   */
  public Result importSql(Path file, Endpoint to, Mode mode, int batchSize, ProgressListener listener) throws Exception {
    if (!Files.isRegularFile(file)) {
      throw new IllegalStateException("file " + file.getFileName() + " does not exist");
    }

    long startTime = System.currentTimeMillis();
    // Read the whole file first, so a broken dump does not leave the target half-written or wiped.
    List<RegisteredPlayer> players = SqlDumpReader.read(file);
    if (players.isEmpty()) {
      throw new IllegalStateException("no accounts of the AUTH table found in " + file.getFileName());
    }

    return this.write(to, mode, batchSize, players.iterator(), players.size(), listener, startTime);
  }

  private Result write(Endpoint to, Mode mode, int batchSize, Iterator<RegisteredPlayer> source, long total,
      ProgressListener listener, long startTime) throws Exception {
    if (batchSize <= 0) {
      batchSize = 1000;
    }

    ConnectionSource targetConnection = null;
    Dao<RegisteredPlayer, String> targetDao = null;
    try {
      targetConnection = this.open(to);
      if (!to.active()) {
        try {
          TableUtils.createTableIfNotExists(targetConnection, RegisteredPlayer.class);
        } catch (SQLException e) {
          if (e.getMessage() == null || !e.getMessage().contains("CREATE INDEX")) {
            throw e;
          }
        }
      }

      targetDao = this.dao(to, targetConnection);
      if (!to.active()) {
        this.plugin.migrateDb(targetDao, to.type(), to.database());
      }

      Set<String> existing = new HashSet<>();
      if (mode == Mode.WIPE) {
        TableUtils.clearTable(targetConnection, RegisteredPlayer.class);
      } else {
        try (CloseableIterator<RegisteredPlayer> iterator = targetDao.queryBuilder()
            .selectColumns(RegisteredPlayer.LOWERCASE_NICKNAME_FIELD).iterator()) {
          while (iterator.hasNext()) {
            existing.add(iterator.next().getLowercaseNickname());
          }
        }
      }

      Counters counters = new Counters();
      long lastProgress = System.currentTimeMillis();
      List<RegisteredPlayer> batch = new ArrayList<>(batchSize);
      while (source.hasNext()) {
        batch.add(source.next());
        if (batch.size() >= batchSize) {
          this.writeBatch(targetDao, batch, existing, mode, counters);
          batch.clear();

          long now = System.currentTimeMillis();
          if (listener != null && now - lastProgress >= PROGRESS_INTERVAL_MILLIS) {
            lastProgress = now;
            listener.onProgress(counters.processed(), total);
          }
        }
      }

      if (!batch.isEmpty()) {
        this.writeBatch(targetDao, batch, existing, mode, counters);
      }

      return new Result(counters.processed(), counters.inserted, counters.updated, counters.skipped, System.currentTimeMillis() - startTime);
    } finally {
      this.close(to, targetConnection, targetDao);
    }
  }

  private void writeBatch(Dao<RegisteredPlayer, String> targetDao, List<RegisteredPlayer> batch, Set<String> existing,
      Mode mode, Counters counters) throws Exception {
    // Count into a local copy so a rolled back batch does not affect the totals.
    Counters batchCounters = new Counters();
    List<String> created = new ArrayList<>();
    targetDao.callBatchTasks(() -> {
      for (RegisteredPlayer player : batch) {
        String id = player.getLowercaseNickname();
        if (id == null || id.isEmpty()) {
          ++batchCounters.skipped;
        } else if (existing.contains(id)) {
          if (mode == Mode.REPLACE) {
            targetDao.update(player);
            ++batchCounters.updated;
          } else {
            ++batchCounters.skipped;
          }
        } else {
          targetDao.create(player);
          created.add(id);
          ++batchCounters.inserted;
        }
      }

      return null;
    });

    existing.addAll(created);
    counters.inserted += batchCounters.inserted;
    counters.updated += batchCounters.updated;
    counters.skipped += batchCounters.skipped;
  }

  private ConnectionSource open(Endpoint endpoint) throws Exception {
    if (endpoint.active()) {
      return this.plugin.getConnectionSource();
    }

    return endpoint.type().connectToORM(endpoint.jdbc(), endpoint.user(), endpoint.password());
  }

  private Dao<RegisteredPlayer, String> dao(Endpoint endpoint, ConnectionSource source) throws SQLException {
    if (endpoint.active()) {
      return this.plugin.getPlayerDao();
    }

    return DaoManager.createDao(source, RegisteredPlayer.class);
  }

  private void close(Endpoint endpoint, ConnectionSource source, Dao<?, ?> dao) {
    if (endpoint.active() || source == null) {
      return;
    }

    if (dao != null) {
      DaoManager.unregisterDao(source, dao);
    }

    try {
      source.close();
    } catch (Exception e) {
      // Ignored: nothing useful can be done with a failed close.
    }
  }

  private static String describe(DatabaseLibrary type, String jdbc, String hostname, String database) {
    String typeName = type.name().toLowerCase(Locale.ROOT);
    if (type.isFileBased()) {
      return typeName + " " + databaseFile(type, jdbc).getFileName();
    }

    return typeName + " " + hostname + "/" + database;
  }

  private static Path databaseFile(DatabaseLibrary type, String jdbc) {
    String path = jdbc.substring(jdbc.indexOf(':', "jdbc:".length()) + 1);
    int parameters = path.indexOf(type.isH2() ? ';' : '?');
    if (parameters != -1) {
      path = path.substring(0, parameters);
    }

    return Path.of(type.isH2() ? path + ".mv.db" : path);
  }

  private static String normalizeJdbc(String jdbc) {
    int parameters = jdbc.indexOf('?');
    String result = parameters == -1 ? jdbc : jdbc.substring(0, parameters);
    return result.replace('\\', '/').toLowerCase(Locale.ROOT);
  }

  public enum Mode {
    /**
     * Keep accounts that already exist in the target.
     */
    SKIP,
    /**
     * Overwrite accounts that already exist in the target.
     */
    REPLACE,
    /**
     * Delete all accounts from the target before copying.
     */
    WIPE;

    public static Mode fromString(String value) {
      return Arrays.stream(values()).filter(mode -> mode.name().equalsIgnoreCase(value)).findFirst().orElse(null);
    }
  }

  public record Endpoint(DatabaseLibrary type, String jdbc, String user, String password, String database, String display, boolean active) {

    public boolean isMissingFile() {
      return !this.active && this.type.isFileBased() && !Files.exists(databaseFile(this.type, this.jdbc));
    }

    public boolean isSameDatabase(Endpoint other) {
      if (this.type.isFileBased() || other.type.isFileBased()) {
        return this.type == other.type && normalizeJdbc(this.jdbc).equals(normalizeJdbc(other.jdbc));
      }

      // MySQL and MariaDB drivers can point to the same server, so compare only "//host/database" for them.
      boolean mysqlFamily = isMysqlFamily(this.type) && isMysqlFamily(other.type);
      if (this.type != other.type && !mysqlFamily) {
        return false;
      }

      return address(this.jdbc).equals(address(other.jdbc));
    }

    private static boolean isMysqlFamily(DatabaseLibrary type) {
      return type == DatabaseLibrary.MYSQL || type == DatabaseLibrary.MARIADB;
    }

    private static String address(String jdbc) {
      String normalized = normalizeJdbc(jdbc);
      int start = normalized.indexOf("//");
      return start == -1 ? normalized : normalized.substring(start);
    }

    @Override
    public String toString() {
      return this.display;
    }
  }

  public record Result(long total, long inserted, long updated, long skipped, long millis) {

  }

  public interface ProgressListener {

    void onProgress(long processed, long total);
  }

  private static final class Counters {

    private long inserted;
    private long updated;
    private long skipped;

    private long processed() {
      return this.inserted + this.updated + this.skipped;
    }
  }
}
