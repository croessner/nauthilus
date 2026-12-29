-- Copyright (C) 2024 Christian Rößner
--
-- This program is free software: you can redistribute it and/or modify
-- it under the terms of the GNU General Public License as published by
-- the Free Software Foundation, either version 3 of the License, or
-- (at your option) any later version.
--
-- This program is distributed in the hope that it will be useful,
-- but WITHOUT ANY WARRANTY; without even the implied warranty of
-- MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
-- GNU General Public License for more details.
--
-- You should have received a copy of the GNU General Public License
-- along with this program. If not, see <https://www.gnu.org/licenses/>.

--[[
    MySQL demo table with full Lua backend examples:

    CREATE TABLE `nauthilus` (
      `id` int(11) NOT NULL AUTO_INCREMENT,
      `username` varchar(255) NOT NULL,
      `password` varchar(255) NOT NULL,
      `account` varchar(255) NOT NULL,
      `totp_secret` varchar(255) DEFAULT NULL,
      `totp_recovery_codes` text DEFAULT NULL,
      `uniqueid` varchar(255) NOT NULL,
      `display_name` varchar(255) DEFAULT NULL,
      PRIMARY KEY (`id`),
      UNIQUE KEY `UsernameIdx` (`username`),
      UNIQUE KEY `AccountIdx` (`account`),
      UNIQUE KEY `UniqueidIdx` (`uniqueid`)
    ) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

    CREATE TABLE `nauthilus_webauthn` (
      `id` int(11) NOT NULL AUTO_INCREMENT,
      `username` varchar(255) NOT NULL,
      `credential` text NOT NULL,
      PRIMARY KEY (`id`),
      KEY `UsernameIdx` (`username`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

    CREATE TABLE `nauthilus_app_password` (
      `id` int(11) NOT NULL AUTO_INCREMENT,
      `username` varchar(255) NOT NULL,
      `record` text NOT NULL,
      PRIMARY KEY (`id`),
      UNIQUE KEY `RecordIdx` (`username`, `record`(500))
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
]]--

local nauthilus_util = require("nauthilus_util")

local nauthilus_password = require("nauthilus_password")

local db = require("db")

local config = {
    shared = true,
    max_connections = 100,
    read_only = false,
}

local function open_mysql()
    local mysql, err_open = db.open("mysql", "nauthilus:nauthilus@tcp(127.0.0.1)/nauthilus", config)
    nauthilus_util.if_error_raise(err_open)

    return mysql
end

-- Prepare, run and close one statement; closing it before raising keeps the server-side
-- prepared statement count bounded (MariaDB/MySQL max_prepared_stmt_count).
local function mysql_run_statement(mysql, method, query, ...)
    local stmt, err_stmt = mysql:stmt(query)
    nauthilus_util.if_error_raise(err_stmt)

    local result, err_run = stmt[method](stmt, ...)
    stmt:close()
    nauthilus_util.if_error_raise(err_run)

    return result
end

local function mysql_query(mysql, query, ...)
    return mysql_run_statement(mysql, "query", query, ...)
end

local function mysql_exec(mysql, query, ...)
    mysql_run_statement(mysql, "exec", query, ...)
end

function nauthilus_backend_verify_password(request)
    local b = nauthilus_backend_result.new()

    local mysql = open_mysql()

    local result = mysql_query(mysql,
        "SELECT account, password, totp_secret, uniqueid, display_name FROM nauthilus WHERE username = ? OR account = ?;",
        request.username,
        request.username)

    -- We do not want to return all results to each protocol
    local filter_result_value = function(key)
        if request.protocol ~= "oidc" and request.protocol ~= "saml" then
            if key == "totp_secret" then
                return true
            elseif key == "uniqueid" then
                return true
            elseif key == "display_name" then
                return true
            end
        end

        return false
    end

    local attributes = {}

    for _, row in pairs(result.rows) do
        for id, name in pairs(result.columns) do
            if name == "password" then
                if not request.no_auth then
                    -- The example assumes crypted passwords in the database.
                    local match, err = nauthilus_password.compare_passwords(row[id], request.password)
                    nauthilus_util.if_error_raise(err)

                    b:authenticated(match)
                end
            else
                local skip = filter_result_value(name)

                if not skip then
                    if name == "account" then
                        b:account_field("account")
                        b:user_found(true)
                    end

                    if name == "totp_secret" and row[id] ~= "" then
                        b:totp_secret_field("totp_secret")
                    end

                    if name == "uniqueid" and row[id] ~= "" then
                        b:unique_user_id_field("uniqueid")
                    end

                    if name == "display_name" and row[id] ~= "" then
                        b:display_name_field("display_name")
                    end

                    attributes[name] = row[id]
                end
            end
        end
    end

    -- Add additional attributes...
    attributes.example = "demo"

    b:attributes(attributes)

    return nauthilus_builtin.BACKEND_RESULT_OK, b
end

function nauthilus_backend_list_accounts()
    local mysql = open_mysql()

    local result, err_query = mysql:query("SELECT account FROM nauthilus LIMIT 100;")
    nauthilus_util.if_error_raise(err_query)

    local accounts = {}

    for _, row in pairs(result.rows) do
        for id, _ in pairs(result.columns) do
            table.insert(accounts, row[id])
        end
    end

    return nauthilus_builtin.BACKEND_RESULT_OK, accounts
end

function nauthilus_backend_add_totp(request)
    local mysql = open_mysql()

    mysql_exec(mysql, "UPDATE nauthilus SET totp_secret = ? WHERE username = ?;", request.totp_secret, request.username)

    return nauthilus_builtin.BACKEND_RESULT_OK
end

function nauthilus_backend_delete_totp(request)
    local mysql = open_mysql()

    mysql_exec(mysql, "UPDATE nauthilus SET totp_secret = NULL WHERE username = ?;", request.username)

    return nauthilus_builtin.BACKEND_RESULT_OK
end

function nauthilus_backend_add_totp_recovery_codes(request)
    local mysql = open_mysql()

    local codes = request.totp_recovery_codes or {}
    local codes_value = table.concat(codes, ",")

    if codes_value == "" then
        mysql_exec(mysql, "UPDATE nauthilus SET totp_recovery_codes = NULL WHERE username = ?;", request.username)
    else
        mysql_exec(mysql, "UPDATE nauthilus SET totp_recovery_codes = ? WHERE username = ?;", codes_value, request.username)
    end

    return nauthilus_builtin.BACKEND_RESULT_OK
end

function nauthilus_backend_delete_totp_recovery_codes(request)
    local mysql = open_mysql()

    mysql_exec(mysql, "UPDATE nauthilus SET totp_recovery_codes = NULL WHERE username = ?;", request.username)

    return nauthilus_builtin.BACKEND_RESULT_OK
end

function nauthilus_backend_get_webauthn_credentials(request)
    local mysql = open_mysql()

    local result = mysql_query(mysql,
        "SELECT credential FROM nauthilus_webauthn WHERE username = ?;",
        request.username)

    local credentials = {}
    for _, row in pairs(result.rows) do
        for id, _ in pairs(result.columns) do
            table.insert(credentials, row[id])
        end
    end

    return nauthilus_builtin.BACKEND_RESULT_OK, credentials
end

function nauthilus_backend_save_webauthn_credential(request)
    local mysql = open_mysql()

    mysql_exec(mysql,
        "INSERT INTO nauthilus_webauthn (username, credential) VALUES (?, ?);",
        request.username,
        request.webauthn_credential)

    return nauthilus_builtin.BACKEND_RESULT_OK
end

function nauthilus_backend_delete_webauthn_credential(request)
    local mysql = open_mysql()

    -- We assume the request.webauthn_credential contains the exact JSON string to delete.
    -- In a real scenario, you might want to delete by ID if provided.
    mysql_exec(mysql,
        "DELETE FROM nauthilus_webauthn WHERE username = ? AND credential = ?;",
        request.username,
        request.webauthn_credential)

    return nauthilus_builtin.BACKEND_RESULT_OK
end

function nauthilus_backend_update_webauthn_credential(request)
    local mysql = open_mysql()

    -- Update existing credential by replacing the old JSON string with the new one.
    mysql_exec(mysql,
        "UPDATE nauthilus_webauthn SET credential = ? WHERE username = ? AND credential = ?;",
        request.webauthn_credential,
        request.username,
        request.webauthn_old_credential)

    return nauthilus_builtin.BACKEND_RESULT_OK
end

-- App passwords. The records are opaque: Nauthilus creates and checks them, and they contain only a hash.
-- For a login request.app_password_login is true. Return records then only if the account may log in, because no other
-- account check runs after this one. Every account of this sample table may log in; add your lock condition here.
function nauthilus_backend_get_app_passwords(request)
    local mysql = open_mysql()

    local result = mysql_query(mysql,
        "SELECT p.record FROM nauthilus_app_password p JOIN nauthilus n ON n.username = p.username " ..
        "WHERE n.username = ? OR n.account = ?;",
        request.username,
        request.username)

    local records = {}
    for _, row in pairs(result.rows) do
        for id, _ in pairs(result.columns) do
            table.insert(records, row[id])
        end
    end

    return nauthilus_builtin.BACKEND_RESULT_OK, records
end

function nauthilus_backend_add_app_password(request)
    local mysql = open_mysql()

    -- Storing the same record again must succeed without a change.
    mysql_exec(mysql,
        "INSERT INTO nauthilus_app_password (username, record) " ..
        "SELECT username, ? FROM nauthilus WHERE username = ? OR account = ? " ..
        "ON DUPLICATE KEY UPDATE record = nauthilus_app_password.record;",
        request.app_password,
        request.username,
        request.username)

    return nauthilus_builtin.BACKEND_RESULT_OK
end

function nauthilus_backend_delete_app_password(request)
    local mysql = open_mysql()

    mysql_exec(mysql,
        "DELETE p FROM nauthilus_app_password p JOIN nauthilus n ON n.username = p.username " ..
        "WHERE (n.username = ? OR n.account = ?) AND p.record = ?;",
        request.username,
        request.username,
        request.app_password)

    return nauthilus_builtin.BACKEND_RESULT_OK
end
