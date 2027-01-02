using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

/// <summary>Bounded, versioned, local summary storage. Never takes raw provider data.</summary>
public sealed class SqliteHistoryStore
{
    private const int SchemaVersion = 1;
    private readonly string _path;
    private static readonly JsonSerializerOptions JsonOptions = new() { MaxDepth = 16 };

    public static string DefaultPath
    {
        get
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(root) || !Path.IsPathFullyQualified(root))
                throw new IOException("Local application data directory unavailable.");
            return Path.Combine(root, "SentinelAI", "history-v1.db");
        }
    }

    public SqliteHistoryStore(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException("History path required.");
        _path = Path.GetFullPath(path);
    }

    private SqliteConnection Open(bool write)
    {
        if (write)
            Directory.CreateDirectory(Path.GetDirectoryName(_path) ?? throw new IOException("History directory unavailable."));
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = _path,
            Mode = write ? SqliteOpenMode.ReadWriteCreate : SqliteOpenMode.ReadOnly,
            Pooling = false,
            DefaultTimeout = 3
        };
        var connection = new SqliteConnection(builder.ConnectionString);
        try
        {
            connection.Open();
            using (var settings = connection.CreateCommand())
            {
                settings.CommandText = "PRAGMA trusted_schema=OFF;";
                settings.ExecuteNonQuery();
                if (write)
                {
                    settings.CommandText = "PRAGMA secure_delete=ON;";
                    settings.ExecuteNonQuery();
                }
            }
            if (write)
            {
                using var tx = connection.BeginTransaction();
                using var command = connection.CreateCommand();
                command.Transaction = tx;
                command.CommandText = "PRAGMA user_version;";
                long version = Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture);
                if (version == 0)
                {
                    command.CommandText = "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%';";
                    if (Convert.ToInt64(command.ExecuteScalar(), CultureInfo.InvariantCulture) != 0)
                        throw new InvalidDataException("Unrecognized history schema.");
                    command.CommandText = "CREATE TABLE history (id TEXT PRIMARY KEY NOT NULL, saved_utc TEXT NOT NULL, payload TEXT NOT NULL);";
                    command.ExecuteNonQuery();
                    command.CommandText = "CREATE INDEX history_saved ON history(saved_utc DESC, id DESC);";
                    command.ExecuteNonQuery();
                    command.CommandText = "PRAGMA user_version=1;";
                    command.ExecuteNonQuery();
                }
                else if (version != SchemaVersion) throw new InvalidDataException("Unsupported history schema.");
                tx.Commit();
            }
            else
            {
                using var check = connection.CreateCommand();
                check.CommandText = "PRAGMA user_version;";
                if (Convert.ToInt64(check.ExecuteScalar(), CultureInfo.InvariantCulture) != SchemaVersion)
                    throw new InvalidDataException("Unsupported history schema.");
            }
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static string Id(Guid id) => id.ToString("D");
    private static string Utc(DateTimeOffset date) => date.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    public void Save(HistoryEntry entry)
    {
        if (!HistorySchema.Valid(entry)) throw new ArgumentException("Invalid reduced history entry.");
        string payload = JsonSerializer.Serialize(entry, JsonOptions);
        if (payload.Length > HistorySchema.MaxPayloadChars) throw new InvalidDataException("Summary exceeds size limit.");
        using var connection = Open(true);
        using var tx = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = tx;
        command.CommandText = "INSERT INTO history(id, saved_utc, payload) VALUES($id,$saved,$payload);";
        command.Parameters.AddWithValue("$id", Id(entry.Id));
        command.Parameters.AddWithValue("$saved", Utc(entry.SavedAt));
        command.Parameters.AddWithValue("$payload", payload);
        command.ExecuteNonQuery();
        command.Parameters.Clear();
        command.CommandText = "DELETE FROM history WHERE id IN (SELECT id FROM history ORDER BY saved_utc DESC,id DESC LIMIT -1 OFFSET $limit);";
        command.Parameters.AddWithValue("$limit", HistorySchema.MaxRecords);
        command.ExecuteNonQuery();
        tx.Commit();
    }

    public HistoryReadResult Read()
    {
        if (!File.Exists(_path)) return new(Array.Empty<HistoryEntry>(), 0);
        var results = new List<HistoryEntry>();
        int invalid = 0;
        using var connection = Open(false);
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT id,saved_utc,CASE WHEN length(payload)<=$chars THEN payload ELSE NULL END FROM history ORDER BY saved_utc DESC,id DESC LIMIT $limit;";
        command.Parameters.AddWithValue("$chars", HistorySchema.MaxPayloadChars);
        command.Parameters.AddWithValue("$limit", HistorySchema.MaxRecords);
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            if (reader.IsDBNull(0) || reader.IsDBNull(1) || reader.IsDBNull(2)) { invalid++; continue; }
            try
            {
                var row = JsonSerializer.Deserialize<HistoryEntry>(reader.GetString(2), JsonOptions);
                if (row is not null && HistorySchema.Valid(row) &&
                    reader.GetString(0) == Id(row.Id) && reader.GetString(1) == Utc(row.SavedAt))
                    results.Add(row);
                else invalid++;
            }
            catch (JsonException) { invalid++; }
            catch (InvalidCastException) { invalid++; }
        }
        return new(results, invalid);
    }

    public bool Remove(Guid id)
    {
        if (id == Guid.Empty || !File.Exists(_path)) return false;
        using var connection = Open(true);
        using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM history WHERE id=$id;";
        command.Parameters.AddWithValue("$id", Id(id));
        return command.ExecuteNonQuery() == 1;
    }

    public int Clear()
    {
        if (!File.Exists(_path)) return 0;
        using var connection = Open(true);
        using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM history;";
        return command.ExecuteNonQuery();
    }
}
