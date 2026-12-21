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

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import net.elytrium.limboauth.model.RegisteredPlayer;

/**
 * Reads LimboAuth accounts from an SQL dump of the AUTH table.
 *
 * <p>Understands INSERT statements (mysqldump, phpMyAdmin, SQLite .dump, H2 SCRIPT, pg_dump --inserts)
 * and COPY ... FROM stdin blocks (pg_dump). Nothing from the file is executed.
 */
final class SqlDumpReader {

  private static final String TABLE_NAME = "AUTH";
  // Column order of a table created by the current version, used when the dump has neither a column list nor CREATE TABLE.
  private static final List<String> DEFAULT_COLUMNS = List.of(
      RegisteredPlayer.NICKNAME_FIELD, RegisteredPlayer.LOWERCASE_NICKNAME_FIELD, RegisteredPlayer.HASH_FIELD, RegisteredPlayer.IP_FIELD,
      RegisteredPlayer.TOTP_TOKEN_FIELD, RegisteredPlayer.REG_DATE_FIELD, RegisteredPlayer.UUID_FIELD, RegisteredPlayer.PREMIUM_UUID_FIELD,
      RegisteredPlayer.LOGIN_IP_FIELD, RegisteredPlayer.LOGIN_DATE_FIELD, RegisteredPlayer.TOKEN_ISSUED_AT_FIELD
  );
  private static final Set<String> CONSTRAINT_WORDS = Set.of(
      "PRIMARY", "KEY", "UNIQUE", "INDEX", "CONSTRAINT", "FOREIGN", "CHECK", "FULLTEXT", "SPATIAL"
  );
  // Marks a DEFAULT value in INSERT: the column then keeps the default of the model.
  private static final Object DEFAULT_VALUE = new Object();

  private final BufferedReader reader;
  private final Map<String, RegisteredPlayer> players = new LinkedHashMap<>();
  private final long now = System.currentTimeMillis();
  private int peeked = -2;
  // mysqldump and phpMyAdmin escape quotes in strings with a backslash, other databases double them.
  private boolean backslashEscapes;
  private List<String> tableColumns;
  private long statementNumber;

  private SqlDumpReader(BufferedReader reader) {
    this.reader = reader;
  }

  /**
   * Reads all accounts from the file. Accounts with the same nickname are merged, the last one wins.
   */
  static List<RegisteredPlayer> read(Path file) throws IOException {
    try (InputStream input = open(file);
        BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
      SqlDumpReader dumpReader = new SqlDumpReader(reader);
      dumpReader.readAll();
      return new ArrayList<>(dumpReader.players.values());
    }
  }

  private static InputStream open(Path file) throws IOException {
    InputStream input = Files.newInputStream(file);
    Path fileName = file.getFileName();
    if (fileName != null && fileName.toString().toLowerCase(Locale.ROOT).endsWith(".gz")) {
      return new GZIPInputStream(input);
    }

    return input;
  }

  private void readAll() throws IOException {
    if (this.peek() == '\uFEFF') {
      this.next();
    }

    String statement;
    while ((statement = this.nextStatement()) != null) {
      ++this.statementNumber;
      try {
        this.handleStatement(statement);
      } catch (IllegalArgumentException e) {
        throw new IllegalArgumentException("statement #" + this.statementNumber + ": " + e.getMessage(), e);
      }
    }
  }

  private void handleStatement(String statement) throws IOException {
    Tokenizer tokens = new Tokenizer(statement, this.backslashEscapes);
    Token first = tokens.next();
    if (first == null || first.type != TokenType.WORD) {
      return;
    }

    switch (first.upper()) {
      case "CREATE" -> this.handleCreate(tokens, statement);
      case "INSERT", "REPLACE" -> this.handleInsert(tokens);
      case "COPY" -> this.handleCopy(tokens);
      default -> {
        // Not related to the accounts table.
      }
    }
  }

  private void handleCreate(Tokenizer tokens, String statement) {
    if (!tokens.skipToWord("TABLE")) {
      return;
    }

    if (statement.toUpperCase(Locale.ROOT).contains("ENGINE=")) {
      this.backslashEscapes = true;
    }

    tokens.skipWords("IF", "NOT", "EXISTS");
    if (!this.readTableName(tokens) || !tokens.consumeSymbol('(')) {
      return;
    }

    List<String> columns = new ArrayList<>();
    boolean partStart = true;
    int depth = 0;
    Token token;
    while ((token = tokens.next()) != null) {
      if (token.isSymbol('(')) {
        ++depth;
      } else if (token.isSymbol(')')) {
        if (depth == 0) {
          break;
        }

        --depth;
      } else if (depth == 0 && token.isSymbol(',')) {
        partStart = true;
        continue;
      } else if (partStart && (token.type == TokenType.QUOTED_ID || token.type == TokenType.WORD) && !CONSTRAINT_WORDS.contains(token.upper())) {
        columns.add(token.upper());
      }

      partStart = false;
    }

    this.tableColumns = columns;
  }

  private void handleInsert(Tokenizer tokens) {
    if (!tokens.skipToWord("INTO") || !this.readTableName(tokens)) {
      return;
    }

    List<String> columns = this.readColumnList(tokens);
    Token values = tokens.next();
    if (values == null || values.type != TokenType.WORD || !(values.upper().equals("VALUES") || values.upper().equals("VALUE"))) {
      // INSERT ... SELECT and other forms can not be read without a database.
      return;
    }

    do {
      if (!tokens.consumeSymbol('(')) {
        throw new IllegalArgumentException("expected '(' in VALUES of the " + TABLE_NAME + " table");
      }

      List<Object> row = new ArrayList<>();
      if (!tokens.consumeSymbol(')')) {
        do {
          row.add(tokens.value());
        } while (tokens.consumeSymbol(','));

        if (!tokens.consumeSymbol(')')) {
          throw new IllegalArgumentException("expected ')' after the values of the " + TABLE_NAME + " table");
        }
      }

      this.addRow(columns, row);
    } while (tokens.consumeSymbol(','));
  }

  private void handleCopy(Tokenizer tokens) throws IOException {
    boolean auth = this.readTableName(tokens);
    List<String> columns = auth ? this.readColumnList(tokens) : null;
    boolean fromStdin = tokens.skipToWord("FROM") && tokens.skipToWord("STDIN");
    if (!fromStdin) {
      return;
    }

    // The rest of the "COPY ... FROM stdin;" line.
    this.readLine();
    String line;
    while ((line = this.readLine()) != null && !line.equals("\\.")) {
      if (!auth) {
        continue;
      }

      List<Object> row = new ArrayList<>();
      for (String field : line.split("\t", -1)) {
        row.add(field.equals("\\N") ? null : unescapeCopy(field));
      }

      this.addRow(columns, row);
    }
  }

  /**
   * Reads a possibly qualified table name, returns true if it is the accounts table.
   */
  private boolean readTableName(Tokenizer tokens) {
    Token name = tokens.next();
    if (name == null || (name.type != TokenType.WORD && name.type != TokenType.QUOTED_ID)) {
      return false;
    }

    while (tokens.consumeSymbol('.')) {
      name = tokens.next();
      if (name == null) {
        return false;
      }
    }

    return name.upper().equals(TABLE_NAME);
  }

  private List<String> readColumnList(Tokenizer tokens) {
    if (!tokens.consumeSymbol('(')) {
      return null;
    }

    List<String> columns = new ArrayList<>();
    do {
      Token column = tokens.next();
      if (column == null || (column.type != TokenType.WORD && column.type != TokenType.QUOTED_ID)) {
        throw new IllegalArgumentException("invalid column list of the " + TABLE_NAME + " table");
      }

      columns.add(column.upper());
    } while (tokens.consumeSymbol(','));

    if (!tokens.consumeSymbol(')')) {
      throw new IllegalArgumentException("invalid column list of the " + TABLE_NAME + " table");
    }

    return columns;
  }

  private void addRow(List<String> columns, List<Object> values) {
    if (columns == null) {
      columns = this.tableColumns == null ? DEFAULT_COLUMNS : this.tableColumns;
    }

    if (columns.size() != values.size()) {
      throw new IllegalArgumentException("a row of the " + TABLE_NAME + " table has " + values.size() + " values, but "
          + columns.size() + " columns are known " + columns + ". Export the dump with column names (complete inserts)");
    }

    Map<String, Object> row = new HashMap<>();
    for (int i = 0; i < columns.size(); ++i) {
      Object value = values.get(i);
      if (value != DEFAULT_VALUE) {
        row.put(columns.get(i), value);
      }
    }

    String nickname = string(row, RegisteredPlayer.NICKNAME_FIELD, null);
    String lowercaseNickname = string(row, RegisteredPlayer.LOWERCASE_NICKNAME_FIELD, null);
    if (lowercaseNickname == null || lowercaseNickname.isEmpty()) {
      if (nickname == null || nickname.isEmpty()) {
        return;
      }

      lowercaseNickname = nickname.toLowerCase(Locale.ROOT);
    }

    if (nickname == null || nickname.isEmpty()) {
      nickname = lowercaseNickname;
    }

    String hash = string(row, RegisteredPlayer.HASH_FIELD, "");
    @SuppressWarnings("deprecation")
    RegisteredPlayer player = new RegisteredPlayer(nickname, lowercaseNickname, hash == null ? "" : hash,
        string(row, RegisteredPlayer.IP_FIELD, null),
        string(row, RegisteredPlayer.TOTP_TOKEN_FIELD, ""),
        number(row, RegisteredPlayer.REG_DATE_FIELD, this.now),
        string(row, RegisteredPlayer.UUID_FIELD, ""),
        string(row, RegisteredPlayer.PREMIUM_UUID_FIELD, ""),
        string(row, RegisteredPlayer.LOGIN_IP_FIELD, null),
        number(row, RegisteredPlayer.LOGIN_DATE_FIELD, this.now));
    player.setTokenIssuedAt(number(row, RegisteredPlayer.TOKEN_ISSUED_AT_FIELD, this.now));
    this.players.put(lowercaseNickname, player);
  }

  private static String string(Map<String, Object> row, String column, String defaultValue) {
    return row.containsKey(column) ? (String) row.get(column) : defaultValue;
  }

  private static Long number(Map<String, Object> row, String column, Long defaultValue) {
    if (!row.containsKey(column)) {
      return defaultValue;
    }

    String value = (String) row.get(column);
    if (value == null || value.isBlank()) {
      return null;
    }

    try {
      return new BigDecimal(value.trim()).longValue();
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException("column " + column + " has a non-numeric value '" + value + "'", e);
    }
  }

  private static String unescapeCopy(String field) {
    if (field.indexOf('\\') == -1) {
      return field;
    }

    StringBuilder builder = new StringBuilder(field.length());
    for (int i = 0; i < field.length(); ++i) {
      char c = field.charAt(i);
      if (c != '\\' || i + 1 == field.length()) {
        builder.append(c);
        continue;
      }

      char escaped = field.charAt(++i);
      switch (escaped) {
        case 'b' -> builder.append('\b');
        case 'f' -> builder.append('\f');
        case 'n' -> builder.append('\n');
        case 'r' -> builder.append('\r');
        case 't' -> builder.append('\t');
        case 'v' -> builder.append('\u000B');
        default -> builder.append(escaped);
      }
    }

    return builder.toString();
  }

  // ---- Splitting the file into statements ----

  private int peek() throws IOException {
    if (this.peeked == -2) {
      this.peeked = this.reader.read();
    }

    return this.peeked;
  }

  private int next() throws IOException {
    int c = this.peek();
    this.peeked = -2;
    return c;
  }

  private String readLine() throws IOException {
    if (this.peek() == -1) {
      return null;
    }

    StringBuilder builder = new StringBuilder();
    int c;
    while ((c = this.next()) != -1 && c != '\n') {
      builder.append((char) c);
    }

    int length = builder.length();
    if (length > 0 && builder.charAt(length - 1) == '\r') {
      builder.setLength(length - 1);
    }

    return builder.toString();
  }

  /**
   * Reads the next statement without comments and without the trailing ';', null at the end of the file.
   */
  private String nextStatement() throws IOException {
    StringBuilder builder = new StringBuilder();
    int c;
    while ((c = this.next()) != -1) {
      switch (c) {
        case '\'' -> {
          builder.append('\'');
          this.copyQuoted(builder, '\'', this.backslashEscapes);
        }
        case '"' -> {
          builder.append('"');
          this.copyQuoted(builder, '"', this.backslashEscapes);
        }
        case '`' -> {
          builder.append('`');
          this.copyQuoted(builder, '`', false);
        }
        case '-' -> {
          if (this.peek() == '-') {
            this.readLine();
            builder.append(' ');
          } else {
            builder.append('-');
          }
        }
        case '#' -> {
          this.readLine();
          builder.append(' ');
        }
        case '/' -> {
          if (this.peek() == '*') {
            this.next();
            if (this.peek() == '!') {
              // MySQL conditional comment, only mysqldump and phpMyAdmin write them.
              this.backslashEscapes = true;
            }

            this.skipBlockComment();
            builder.append(' ');
          } else {
            builder.append('/');
          }
        }
        case ';' -> {
          return builder.toString();
        }
        default -> builder.append((char) c);
      }
    }

    return builder.toString().isBlank() ? null : builder.toString();
  }

  private void copyQuoted(StringBuilder builder, char quote, boolean backslash) throws IOException {
    int c;
    while ((c = this.next()) != -1) {
      builder.append((char) c);
      if (backslash && c == '\\') {
        int escaped = this.next();
        if (escaped == -1) {
          break;
        }

        builder.append((char) escaped);
      } else if (c == quote) {
        if (this.peek() != quote) {
          return;
        }

        builder.append((char) this.next());
      }
    }

    throw new IllegalArgumentException("unterminated " + quote + " quote at the end of the file");
  }

  private void skipBlockComment() throws IOException {
    int previous = 0;
    int c;
    while ((c = this.next()) != -1) {
      if (previous == '*' && c == '/') {
        return;
      }

      previous = c;
    }
  }

  // ---- Parsing a single statement ----

  private enum TokenType {
    WORD, QUOTED_ID, STRING, NUMBER, SYMBOL
  }

  private record Token(TokenType type, String text) {

    String upper() {
      return this.text.toUpperCase(Locale.ROOT);
    }

    boolean isSymbol(char symbol) {
      return this.type == TokenType.SYMBOL && this.text.charAt(0) == symbol;
    }
  }

  private static final class Tokenizer {

    private final String input;
    private final boolean backslashEscapes;
    private int position;
    private Token peeked;

    private Tokenizer(String input, boolean backslashEscapes) {
      this.input = input;
      this.backslashEscapes = backslashEscapes;
    }

    Token next() {
      if (this.peeked != null) {
        Token token = this.peeked;
        this.peeked = null;
        return token;
      }

      return this.read();
    }

    Token peek() {
      if (this.peeked == null) {
        this.peeked = this.read();
      }

      return this.peeked;
    }

    boolean consumeSymbol(char symbol) {
      Token token = this.peek();
      if (token != null && token.isSymbol(symbol)) {
        this.next();
        return true;
      }

      return false;
    }

    boolean skipToWord(String word) {
      Token token;
      while ((token = this.next()) != null) {
        if (token.type == TokenType.WORD && token.upper().equals(word)) {
          return true;
        }
      }

      return false;
    }

    void skipWords(String... words) {
      for (String word : words) {
        Token token = this.peek();
        if (token == null || token.type != TokenType.WORD || !token.upper().equals(word)) {
          return;
        }

        this.next();
      }
    }

    /**
     * Reads one value of a VALUES row: a String, null or DEFAULT_VALUE.
     */
    Object value() {
      Token token = this.next();
      if (token == null) {
        throw new IllegalArgumentException("unexpected end of the statement in VALUES");
      }

      switch (token.type) {
        case STRING, NUMBER, QUOTED_ID -> {
          return token.text;
        }
        case WORD -> {
          String word = token.upper();
          if (this.consumeSymbol('(')) {
            return this.function(word);
          }

          return switch (word) {
            case "NULL" -> null;
            case "DEFAULT" -> DEFAULT_VALUE;
            case "TRUE" -> "1";
            case "FALSE" -> "0";
            default -> {
              if (word.startsWith("_")) {
                // MySQL charset introducer, e.g. _utf8mb4'text'.
                yield this.value();
              }

              throw new IllegalArgumentException("unsupported value " + token.text);
            }
          };
        }
        default -> {
          if (token.isSymbol('-') || token.isSymbol('+')) {
            Object value = this.value();
            return token.isSymbol('-') && value instanceof String number ? "-" + number : value;
          }

          throw new IllegalArgumentException("unexpected '" + token.text + "' in VALUES");
        }
      }
    }

    private Object function(String name) {
      Object value = this.consumeSymbol(')') ? null : this.value();
      int depth = 0;
      Token token;
      while ((token = this.next()) != null) {
        if (token.isSymbol('(')) {
          ++depth;
        } else if (token.isSymbol(')')) {
          if (depth == 0) {
            break;
          }

          --depth;
        }
      }

      if (name.equals("STRINGDECODE") && value instanceof String text) {
        // H2 1.4 SCRIPT writes non-ASCII text as STRINGDECODE('\u00e4').
        return unescapeJava(text);
      }

      return value;
    }

    private Token read() {
      String input = this.input;
      int length = input.length();
      while (this.position < length && Character.isWhitespace(input.charAt(this.position))) {
        ++this.position;
      }

      if (this.position >= length) {
        return null;
      }

      char c = input.charAt(this.position);
      char nextChar = this.position + 1 < length ? input.charAt(this.position + 1) : 0;
      if ((c == 'E' || c == 'e') && nextChar == '\'') {
        ++this.position;
        return new Token(TokenType.STRING, this.readString(true));
      } else if ((c == 'N' || c == 'n') && nextChar == '\'') {
        ++this.position;
        return new Token(TokenType.STRING, this.readString(this.backslashEscapes));
      } else if ((c == 'X' || c == 'x') && nextChar == '\'') {
        ++this.position;
        return new Token(TokenType.STRING, decodeHex(this.readString(false)));
      } else if ((c == 'U' || c == 'u') && nextChar == '&' && this.position + 2 < length && input.charAt(this.position + 2) == '\'') {
        this.position += 2;
        return new Token(TokenType.STRING, unescapeUnicode(this.readString(false)));
      } else if (c == '0' && (nextChar == 'x' || nextChar == 'X')) {
        // mysqldump --hex-blob.
        this.position += 2;
        int start = this.position;
        while (this.position < length && Character.digit(input.charAt(this.position), 16) != -1) {
          ++this.position;
        }

        return new Token(TokenType.STRING, decodeHex(input.substring(start, this.position)));
      } else if (Character.isLetter(c) || c == '_' || c == '$') {
        int start = this.position;
        while (this.position < length && (Character.isLetterOrDigit(input.charAt(this.position))
            || input.charAt(this.position) == '_' || input.charAt(this.position) == '$')) {
          ++this.position;
        }

        return new Token(TokenType.WORD, input.substring(start, this.position));
      } else if (Character.isDigit(c) || (c == '.' && Character.isDigit(nextChar))) {
        int start = this.position;
        while (this.position < length) {
          char current = input.charAt(this.position);
          boolean exponentSign = (current == '+' || current == '-') && (input.charAt(this.position - 1) == 'e' || input.charAt(this.position - 1) == 'E');
          if (!Character.isDigit(current) && current != '.' && current != 'e' && current != 'E' && !exponentSign) {
            break;
          }

          ++this.position;
        }

        return new Token(TokenType.NUMBER, input.substring(start, this.position));
      } else if (c == '\'') {
        return new Token(TokenType.STRING, this.readString(this.backslashEscapes));
      } else if (c == '"' || c == '`') {
        ++this.position;
        return new Token(TokenType.QUOTED_ID, this.readUntil(c, c == '"' && this.backslashEscapes));
      } else if (c == '[') {
        ++this.position;
        int end = input.indexOf(']', this.position);
        if (end == -1) {
          throw new IllegalArgumentException("unterminated [ quote");
        }

        String name = input.substring(this.position, end);
        this.position = end + 1;
        return new Token(TokenType.QUOTED_ID, name);
      }

      ++this.position;
      return new Token(TokenType.SYMBOL, String.valueOf(c));
    }

    private String readString(boolean backslash) {
      ++this.position;
      return this.readUntil('\'', backslash);
    }

    private String readUntil(char quote, boolean backslash) {
      String input = this.input;
      StringBuilder builder = new StringBuilder();
      while (this.position < input.length()) {
        char c = input.charAt(this.position++);
        if (backslash && c == '\\' && this.position < input.length()) {
          char escaped = input.charAt(this.position++);
          switch (escaped) {
            case '0' -> builder.append('\0');
            case 'b' -> builder.append('\b');
            case 'n' -> builder.append('\n');
            case 'r' -> builder.append('\r');
            case 't' -> builder.append('\t');
            case 'Z' -> builder.append('\u001A');
            case '%', '_' -> builder.append('\\').append(escaped);
            default -> builder.append(escaped);
          }
        } else if (c == quote) {
          if (this.position < input.length() && input.charAt(this.position) == quote) {
            builder.append(quote);
            ++this.position;
          } else {
            return builder.toString();
          }
        } else {
          builder.append(c);
        }
      }

      throw new IllegalArgumentException("unterminated " + quote + " quote");
    }

    private static String decodeHex(String hex) {
      if (hex.length() % 2 != 0) {
        hex = "0" + hex;
      }

      return new String(HexFormat.of().parseHex(hex), StandardCharsets.UTF_8);
    }

    private static String unescapeUnicode(String text) {
      StringBuilder builder = new StringBuilder(text.length());
      for (int i = 0; i < text.length(); ++i) {
        char c = text.charAt(i);
        if (c == '\\' && i + 1 < text.length() && text.charAt(i + 1) == '\\') {
          builder.append('\\');
          ++i;
        } else if (c == '\\' && i + 7 < text.length() && text.charAt(i + 1) == '+') {
          builder.appendCodePoint(Integer.parseInt(text.substring(i + 2, i + 8), 16));
          i += 7;
        } else if (c == '\\' && i + 4 < text.length()) {
          builder.append((char) Integer.parseInt(text.substring(i + 1, i + 5), 16));
          i += 4;
        } else {
          builder.append(c);
        }
      }

      return builder.toString();
    }

    private static String unescapeJava(String text) {
      StringBuilder builder = new StringBuilder(text.length());
      for (int i = 0; i < text.length(); ++i) {
        char c = text.charAt(i);
        if (c != '\\' || i + 1 == text.length()) {
          builder.append(c);
          continue;
        }

        char escaped = text.charAt(++i);
        switch (escaped) {
          case 'u' -> {
            builder.append((char) Integer.parseInt(text.substring(i + 1, i + 5), 16));
            i += 4;
          }
          case 'b' -> builder.append('\b');
          case 'f' -> builder.append('\f');
          case 'n' -> builder.append('\n');
          case 'r' -> builder.append('\r');
          case 't' -> builder.append('\t');
          default -> builder.append(escaped);
        }
      }

      return builder.toString();
    }
  }
}
