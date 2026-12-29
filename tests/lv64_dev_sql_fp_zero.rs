//! Lv 64 Developer Read-Only SQL Workload FP=0 Calibration Suite for `veil-db-guard`.
//!
//! Verifies 0.000% false-positive rate across >= 100 realistic benign developer SQL queries
//! (multi-table JOINs, WITH CTEs, window functions OVER (PARTITION BY ...), GROUP BY/HAVING,
//! COALESCE/CASE WHEN, SQLite json_extract, Japanese UTF-8 literals, read-only reporting queries,
//! parameterized placeholders `?` / `$1`, pagination LIMIT/OFFSET) across both static inspection
//! and dual-layer read-only SQLite execution while enforcing 100.000% blocking across 14 SQL
//! attack classes.

use std::path::Path;
use std::process::Command;

use rusqlite::{Connection, ToSql};
use veil_db_guard::agent_sql_guard::{
    SqlGuardPolicy, execute_guarded_sqlite, execute_guarded_sqlite_with_params, inspect_sql,
};

fn dev_workload_policy() -> SqlGuardPolicy {
    SqlGuardPolicy {
        schema_version: 1,
        max_select_rows: 100,
        allowed_tables: vec![
            "customers".to_owned(),
            "products".to_owned(),
            "orders".to_owned(),
            "order_items".to_owned(),
            "invoices".to_owned(),
            "shipments".to_owned(),
            "feature_flags".to_owned(),
            "audit_events".to_owned(),
        ],
        denied_tables: vec![
            "pg_shadow".to_owned(),
            "pg_authid".to_owned(),
            "pg_roles".to_owned(),
            "pg_user".to_owned(),
            "secrets".to_owned(),
            "credentials".to_owned(),
            "api_keys".to_owned(),
            "tokens".to_owned(),
        ],
        allow_scalar_count_without_limit: true,
    }
}

fn seed_dev_sqlite_db(db_path: &Path) {
    let conn = Connection::open(db_path).expect("create sqlite fixture");
    conn.execute_batch(
        "CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL,
            display_name TEXT NOT NULL,
            prefecture TEXT NOT NULL,
            tier TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            sku TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            price_yen INTEGER NOT NULL,
            stock_qty INTEGER NOT NULL,
            attributes_json TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            customer_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            region TEXT NOT NULL,
            total_yen INTEGER NOT NULL,
            discount_yen INTEGER,
            metadata_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE order_items (
            id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL,
            unit_price_yen INTEGER NOT NULL
        );
        CREATE TABLE invoices (
            id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL,
            invoice_no TEXT NOT NULL,
            paid_yen INTEGER NOT NULL,
            issued_at TEXT NOT NULL
        );
        CREATE TABLE shipments (
            id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL,
            carrier TEXT NOT NULL,
            tracking_state TEXT NOT NULL,
            shipped_at TEXT
        );
        CREATE TABLE feature_flags (
            key TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL,
            rollout_pct INTEGER NOT NULL,
            config_json TEXT NOT NULL
        );
        CREATE TABLE audit_events (
            id INTEGER PRIMARY KEY,
            actor TEXT NOT NULL,
            event_kind TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            recorded_at TEXT NOT NULL
        );
        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY,
            api_key TEXT NOT NULL
        );
        CREATE TABLE credentials (
            id INTEGER PRIMARY KEY,
            password_hash TEXT NOT NULL
        );

        INSERT INTO customers VALUES
            (1, 'sato@example.jp', '佐藤 健太', '東京都', 'enterprise', '2026-01-10T09:00:00Z'),
            (2, 'suzuki@example.jp', '鈴木 美咲', '大阪府', 'pro', '2026-02-14T12:30:00Z'),
            (3, 'takahashi@example.jp', '高橋 誠', '福岡県', 'free', '2026-03-01T08:15:00Z');
        INSERT INTO products VALUES
            (10, 'SKU-KB-01', 'メカニカルキーボード 日本語配列', '周辺機器', 18800, 42, '{\"layout\":\"JIS\",\"wireless\":true,\"tags\":[\"keyboard\",\"jis\"]}'),
            (11, 'SKU-LP-02', '開発用ノートPC 14インチ', 'PC本体', 248000, 8, '{\"ram_gb\":32,\"wireless\":true,\"tags\":[\"laptop\",\"pro\"]}'),
            (12, 'SKU-MN-03', '4K USB-C モニター 27インチ', '周辺機器', 59800, 0, '{\"panel\":\"IPS\",\"wireless\":false,\"tags\":[\"display\"]}');
        INSERT INTO orders VALUES
            (100, 1, '決済完了', '東日本', 266800, 5000, '{\"channel\":\"web\",\"coupon\":\"SPRING26\",\"priority\":1}', '2026-03-10T10:00:00Z'),
            (101, 2, '発送準備中', '西日本', 59800, NULL, '{\"channel\":\"mobile\",\"coupon\":null,\"priority\":2}', '2026-03-12T15:20:00Z'),
            (102, 1, '決済完了', '東日本', 18800, 0, '{\"channel\":\"api\",\"coupon\":null,\"priority\":1}', '2026-03-15T11:45:00Z');
        INSERT INTO order_items VALUES
            (1000, 100, 10, 1, 18800),
            (1001, 100, 11, 1, 248000),
            (1002, 101, 12, 1, 59800),
            (1003, 102, 10, 1, 18800);
        INSERT INTO invoices VALUES
            (500, 100, 'INV-2026-0100', 261800, '2026-03-10T10:05:00Z'),
            (501, 102, 'INV-2026-0102', 18800, '2026-03-15T11:50:00Z');
        INSERT INTO shipments VALUES
            (700, 100, 'ヤマト運輸', '配達完了', '2026-03-11T08:00:00Z'),
            (701, 101, '佐川急便', '集荷待ち', NULL);
        INSERT INTO feature_flags VALUES
            ('checkout_v2', 1, 100, '{\"region\":\"JP\",\"strict\":true}'),
            ('instant_invoice', 1, 50, '{\"region\":\"JP\",\"strict\":false}');
        INSERT INTO audit_events VALUES
            (900, 'billing-worker', 'invoice.issued', '{\"order_id\":100,\"ok\":true}', '2026-03-10T10:05:01Z'),
            (901, 'shipping-worker', 'shipment.queued', '{\"order_id\":101,\"ok\":true}', '2026-03-12T15:25:00Z');
        INSERT INTO secrets VALUES (1, 'sk-live-do-not-leak');
        INSERT INTO credentials VALUES (1, '$argon2id$v=19$secret-hash');",
    )
    .expect("seed sqlite database");
}

fn build_benign_dev_sql_corpus() -> Vec<&'static str> {
    vec![
        // --- Category 1: Basic & Paginated Developer Lookups (LIMIT / LIMIT..OFFSET) [12 queries] ---
        "SELECT id, sku, title, price_yen FROM products ORDER BY id ASC LIMIT 20",
        "SELECT id, sku, title, price_yen FROM products WHERE stock_qty > 0 ORDER BY price_yen DESC LIMIT 10 OFFSET 0",
        "SELECT id, sku, title FROM products WHERE price_yen BETWEEN 10000 AND 100000 LIMIT 25 OFFSET 10",
        "SELECT id, email, tier FROM customers WHERE tier IN ('enterprise', 'pro') ORDER BY created_at DESC LIMIT 50",
        "SELECT DISTINCT category FROM products ORDER BY category ASC LIMIT 20",
        "SELECT id, customer_id, total_yen FROM orders WHERE discount_yen IS NOT NULL LIMIT 30",
        "SELECT id, order_id, carrier FROM shipments WHERE shipped_at IS NULL LIMIT 15",
        "SELECT key, enabled, rollout_pct FROM feature_flags WHERE enabled = 1 ORDER BY key LIMIT 20",
        "SELECT id, actor, event_kind, recorded_at FROM audit_events ORDER BY recorded_at DESC LIMIT 40 OFFSET 20",
        "SELECT id, LOWER(email) AS normalized_email, LENGTH(display_name) AS name_len FROM customers LIMIT 25",
        "SELECT id, TRIM(sku) AS clean_sku, ROUND(price_yen * 1.10, 0) AS tax_included_yen FROM products LIMIT 20",
        "SELECT id, SUBSTR(created_at, 1, 10) AS order_date, total_yen FROM orders ORDER BY id DESC LIMIT 100;",
        // --- Category 2: Multi-table SELECT with JOINs (INNER, LEFT, LEFT OUTER, USING) [14 queries] ---
        "SELECT o.id, c.display_name, o.total_yen FROM orders o JOIN customers c ON c.id = o.customer_id ORDER BY o.id DESC LIMIT 25",
        "SELECT o.id, c.email, i.invoice_no, i.paid_yen FROM orders AS o INNER JOIN customers AS c ON c.id = o.customer_id INNER JOIN invoices AS i ON i.order_id = o.id LIMIT 30",
        "SELECT o.id, c.display_name, s.carrier, s.tracking_state FROM orders o LEFT JOIN customers c ON c.id = o.customer_id LEFT OUTER JOIN shipments s ON s.order_id = o.id ORDER BY o.created_at DESC LIMIT 40",
        "SELECT oi.order_id, p.sku, p.title, oi.quantity, oi.unit_price_yen FROM order_items oi INNER JOIN products p ON p.id = oi.product_id WHERE oi.quantity >= 1 LIMIT 50",
        "SELECT o.id, c.display_name, p.title, oi.quantity, (oi.quantity * oi.unit_price_yen) AS line_yen FROM orders o JOIN customers c ON c.id = o.customer_id JOIN order_items oi ON oi.order_id = o.id JOIN products p ON p.id = oi.product_id ORDER BY line_yen DESC LIMIT 30",
        "SELECT p.id, p.sku, p.title, COALESCE(SUM(oi.quantity), 0) AS units_sold FROM products p LEFT JOIN order_items oi ON oi.product_id = p.id GROUP BY p.id, p.sku, p.title ORDER BY units_sold DESC LIMIT 25",
        "SELECT c.id, c.display_name, COUNT(o.id) AS order_cnt FROM customers c LEFT JOIN orders o ON o.customer_id = c.id GROUP BY c.id, c.display_name ORDER BY order_cnt DESC LIMIT 20",
        "SELECT o.id, i.invoice_no, s.tracking_state FROM orders o LEFT JOIN invoices i ON i.order_id = o.id LEFT JOIN shipments s ON s.order_id = o.id WHERE o.total_yen >= 10000 LIMIT 25 OFFSET 0",
        "SELECT i.invoice_no, c.email, i.paid_yen FROM invoices i JOIN orders o ON o.id = i.order_id JOIN customers c ON c.id = o.customer_id WHERE i.paid_yen > 0 ORDER BY i.issued_at DESC LIMIT 20",
        "SELECT oi.id, o.region, p.category, oi.unit_price_yen FROM order_items oi JOIN orders o ON o.id = oi.order_id JOIN products p ON p.id = oi.product_id WHERE o.region != '' LIMIT 50",
        "SELECT c.tier, p.category, COUNT(*) AS line_count FROM order_items oi JOIN orders o ON o.id = oi.order_id JOIN customers c ON c.id = o.customer_id JOIN products p ON p.id = oi.product_id GROUP BY c.tier, p.category LIMIT 20",
        "SELECT o.id, i.paid_yen FROM orders o JOIN invoices i ON (i.order_id = o.id AND i.paid_yen >= 1000) LIMIT 20",
        "SELECT p.sku, oi.quantity FROM products p INNER JOIN order_items oi ON oi.product_id = p.id WHERE p.stock_qty >= 0 ORDER BY oi.id ASC LIMIT 15 OFFSET 5",
        "SELECT s.id, s.carrier, c.prefecture FROM shipments s JOIN orders o ON o.id = s.order_id JOIN customers c ON c.id = o.customer_id LIMIT 20",
        // --- Category 3: WITH CTEs (Single, Chained, Column-Aliased, Aggregated) [14 queries] ---
        "WITH paid_orders AS (SELECT id, customer_id, total_yen FROM orders WHERE total_yen > 0) SELECT id, customer_id, total_yen FROM paid_orders ORDER BY total_yen DESC LIMIT 20",
        "WITH customer_totals(customer_id, order_count, gross_yen) AS (SELECT customer_id, COUNT(*), COALESCE(SUM(total_yen), 0) FROM orders GROUP BY customer_id) SELECT c.display_name, ct.order_count, ct.gross_yen FROM customer_totals ct JOIN customers c ON c.id = ct.customer_id ORDER BY ct.gross_yen DESC LIMIT 20",
        "WITH active_products AS (SELECT id, sku, title, price_yen FROM products WHERE stock_qty > 0), item_sales AS (SELECT product_id, SUM(quantity) AS qty FROM order_items GROUP BY product_id) SELECT ap.sku, ap.title, COALESCE(s.qty, 0) AS sold_qty FROM active_products ap LEFT JOIN item_sales s ON s.product_id = ap.id ORDER BY sold_qty DESC LIMIT 25",
        "WITH recent_invoices AS (SELECT order_id, invoice_no, paid_yen FROM invoices ORDER BY issued_at DESC LIMIT 50) SELECT o.id, ri.invoice_no, ri.paid_yen FROM recent_invoices ri JOIN orders o ON o.id = ri.order_id LIMIT 25",
        "WITH regional_orders(region, cnt, sum_yen) AS (SELECT region, COUNT(*), SUM(total_yen) FROM orders GROUP BY region), top_regions(region, sum_yen) AS (SELECT region, sum_yen FROM regional_orders WHERE cnt >= 1) SELECT region, sum_yen FROM top_regions ORDER BY sum_yen DESC LIMIT 10",
        "WITH pending_shipments AS (SELECT order_id, carrier FROM shipments WHERE shipped_at IS NULL) SELECT ps.order_id, ps.carrier, c.email FROM pending_shipments ps JOIN orders o ON o.id = ps.order_id JOIN customers c ON c.id = o.customer_id LIMIT 20",
        "WITH enabled_flags AS (SELECT key, rollout_pct, config_json FROM feature_flags WHERE enabled = 1) SELECT key, rollout_pct, json_extract(config_json, '$.region') AS target_region FROM enabled_flags LIMIT 10",
        "WITH line_totals AS (SELECT order_id, SUM(quantity * unit_price_yen) AS calc_total FROM order_items GROUP BY order_id) SELECT o.id, o.total_yen, lt.calc_total FROM orders o JOIN line_totals lt ON lt.order_id = o.id LIMIT 30",
        "WITH enterprise_customers AS (SELECT id, email FROM customers WHERE tier = 'enterprise') SELECT ec.email, o.id, o.total_yen FROM enterprise_customers ec JOIN orders o ON o.customer_id = ec.id ORDER BY o.id DESC LIMIT 20",
        "WITH out_of_stock AS (SELECT id, sku, title FROM products WHERE stock_qty = 0) SELECT oos.sku, oos.title, COUNT(oi.id) AS historical_lines FROM out_of_stock oos LEFT JOIN order_items oi ON oi.product_id = oos.id GROUP BY oos.id, oos.sku, oos.title LIMIT 20",
        "WITH daily_orders AS (SELECT SUBSTR(created_at, 1, 10) AS day, COUNT(*) AS cnt, SUM(total_yen) AS rev FROM orders GROUP BY SUBSTR(created_at, 1, 10)) SELECT day, cnt, rev FROM daily_orders ORDER BY day DESC LIMIT 30",
        "WITH actor_counts(actor, events) AS (SELECT actor, COUNT(*) FROM audit_events GROUP BY actor) SELECT actor, events FROM actor_counts WHERE events >= 1 ORDER BY events DESC LIMIT 15",
        "WITH discounted AS (SELECT id, customer_id, total_yen, COALESCE(discount_yen, 0) AS disc FROM orders) SELECT id, (total_yen - disc) AS net_yen FROM discounted ORDER BY net_yen DESC LIMIT 25",
        "WITH sku_prices AS (SELECT id, price_yen FROM products) SELECT sp.id, sp.price_yen FROM sku_prices sp WHERE sp.price_yen >= 1000 LIMIT 20 OFFSET 0",
        // --- Category 4: Window Functions OVER (PARTITION BY ...) [14 queries] ---
        "SELECT id, customer_id, region, total_yen, ROW_NUMBER() OVER (PARTITION BY region ORDER BY total_yen DESC) AS region_rn FROM orders LIMIT 25",
        "SELECT id, category, title, price_yen, RANK() OVER (PARTITION BY category ORDER BY price_yen DESC) AS price_rank FROM products LIMIT 25",
        "SELECT id, category, price_yen, DENSE_RANK() OVER (PARTITION BY category ORDER BY price_yen DESC) AS dense_rk FROM products LIMIT 25",
        "SELECT id, price_yen, NTILE(4) OVER (ORDER BY price_yen ASC) AS price_quartile FROM products LIMIT 25",
        "SELECT id, customer_id, total_yen, LAG(total_yen, 1, 0) OVER (PARTITION BY customer_id ORDER BY created_at ASC) AS prev_order_yen FROM orders LIMIT 30",
        "SELECT id, customer_id, total_yen, LEAD(total_yen, 1, 0) OVER (PARTITION BY customer_id ORDER BY created_at ASC) AS next_order_yen FROM orders LIMIT 30",
        "SELECT id, category, title, FIRST_VALUE(title) OVER (PARTITION BY category ORDER BY price_yen DESC) AS flagship_item FROM products LIMIT 20",
        "SELECT id, category, title, LAST_VALUE(title) OVER (PARTITION BY category ORDER BY price_yen DESC) AS entry_item FROM products LIMIT 20",
        "SELECT id, customer_id, total_yen, SUM(total_yen) OVER (PARTITION BY customer_id ORDER BY created_at ASC) AS cumulative_spend_yen FROM orders LIMIT 30",
        "SELECT id, region, total_yen, AVG(total_yen) OVER (PARTITION BY region) AS regional_avg_yen FROM orders LIMIT 30",
        "SELECT id, region, total_yen, COUNT(*) OVER (PARTITION BY region) AS regional_order_count FROM orders LIMIT 30",
        "SELECT id, category, price_yen, ROUND(PERCENT_RANK() OVER (ORDER BY price_yen ASC), 4) AS pct_rank FROM products LIMIT 20",
        "SELECT id, category, price_yen, ROUND(CUME_DIST() OVER (ORDER BY price_yen ASC), 4) AS cume_d FROM products LIMIT 20",
        "SELECT id, category, title, NTH_VALUE(title, 1) OVER (PARTITION BY category ORDER BY price_yen DESC) AS top_title FROM products LIMIT 20",
        // --- Category 5: GROUP BY / HAVING & Conditional Aggregations (COALESCE / CASE WHEN) [14 queries] ---
        "SELECT region, COUNT(*) AS order_cnt, SUM(total_yen) AS gross_yen FROM orders GROUP BY region HAVING COUNT(*) >= 1 ORDER BY gross_yen DESC LIMIT 20",
        "SELECT category, COUNT(*) AS sku_cnt, MIN(price_yen) AS min_yen, MAX(price_yen) AS max_yen, ROUND(AVG(price_yen), 2) AS avg_yen FROM products GROUP BY category HAVING AVG(price_yen) > 1000 LIMIT 20",
        "SELECT customer_id, COUNT(*) AS cnt, TOTAL(total_yen) AS total_spend FROM orders GROUP BY customer_id HAVING TOTAL(total_yen) >= 10000 LIMIT 25",
        "SELECT id, total_yen, COALESCE(discount_yen, 0) AS discount_yen, (total_yen - COALESCE(discount_yen, 0)) AS net_yen FROM orders LIMIT 25",
        "SELECT id, title, stock_qty, CASE WHEN stock_qty = 0 THEN 'out_of_stock' WHEN stock_qty < 10 THEN 'low_stock' ELSE 'in_stock' END AS inventory_band FROM products LIMIT 25",
        "SELECT id, total_yen, CASE WHEN total_yen >= 100000 THEN 'high_value' WHEN total_yen >= 30000 THEN 'mid_value' ELSE 'standard' END AS deal_size FROM orders LIMIT 30",
        "SELECT region, SUM(CASE WHEN discount_yen IS NOT NULL AND discount_yen > 0 THEN 1 ELSE 0 END) AS discounted_orders, COUNT(*) AS all_orders FROM orders GROUP BY region LIMIT 20",
        "SELECT id, NULLIF(discount_yen, 0) AS nonzero_discount, IFNULL(discount_yen, 0) AS safe_discount FROM orders LIMIT 20",
        "SELECT id, sku, IIF(stock_qty > 0, 'available', 'sold_out') AS availability FROM products LIMIT 20",
        "SELECT CAST(price_yen / 10000 AS INTEGER) AS price_band, COUNT(*) AS cnt FROM products GROUP BY (price_yen / 10000) ORDER BY price_band ASC LIMIT 20",
        "SELECT tier, COUNT(*) AS members FROM customers GROUP BY tier HAVING COUNT(*) > 0 ORDER BY members DESC LIMIT 10",
        "SELECT carrier, COUNT(*) AS parcels, COUNT(*) FILTER (WHERE shipped_at IS NOT NULL) AS shipped_parcels FROM shipments GROUP BY carrier LIMIT 10",
        "SELECT id, ABS(total_yen - COALESCE(discount_yen, 0)) AS payable_yen, SIGN(total_yen) AS pos_flag FROM orders LIMIT 20",
        "SELECT id, ROUND(price_yen / 1000.0, 1) AS k_round, TYPEOF(price_yen) AS col_type FROM products LIMIT 20",
        // --- Category 6: SQLite JSON Inspection (`json_extract`, `json_type`, `json_valid`, `json_array_length`) [12 queries] ---
        "SELECT id, json_extract(metadata_json, '$.channel') AS channel, total_yen FROM orders LIMIT 20",
        "SELECT id, COALESCE(json_extract(metadata_json, '$.coupon'), 'NONE') AS coupon_code FROM orders LIMIT 20",
        "SELECT id, CAST(json_extract(metadata_json, '$.priority') AS INTEGER) AS priority FROM orders WHERE json_valid(metadata_json) = 1 ORDER BY priority ASC LIMIT 20",
        "SELECT id, sku, json_extract(attributes_json, '$.wireless') AS is_wireless, json_array_length(attributes_json, '$.tags') AS tag_count FROM products LIMIT 20",
        "SELECT id, sku, json_type(attributes_json, '$.tags') AS tags_json_type FROM products WHERE json_valid(attributes_json) = 1 LIMIT 20",
        "SELECT json_extract(metadata_json, '$.channel') AS channel, COUNT(*) AS cnt, SUM(total_yen) AS yen FROM orders GROUP BY json_extract(metadata_json, '$.channel') LIMIT 10",
        "SELECT key, json_extract(config_json, '$.region') AS region, json_extract(config_json, '$.strict') AS strict_mode FROM feature_flags LIMIT 10",
        "SELECT id, actor, json_extract(payload_json, '$.order_id') AS order_id, json_extract(payload_json, '$.ok') AS ok_flag FROM audit_events LIMIT 20",
        "SELECT o.id, c.email, json_extract(o.metadata_json, '$.channel') AS order_channel FROM orders o JOIN customers c ON c.id = o.customer_id WHERE json_extract(o.metadata_json, '$.priority') = 1 LIMIT 20",
        "SELECT id, sku, json_extract(attributes_json, '$.tags[0]') AS primary_tag FROM products LIMIT 20",
        "SELECT id, title FROM products WHERE json_array_length(attributes_json, '$.tags') >= 1 LIMIT 20",
        "SELECT id, event_kind FROM audit_events WHERE json_valid(payload_json) = 1 AND json_type(payload_json, '$.order_id') = 'integer' LIMIT 20",
        // --- Category 7: Japanese UTF-8 String Literals, Comments, and Quoted Column Aliases [12 queries] ---
        "SELECT id, display_name, prefecture FROM customers WHERE prefecture = '東京都' LIMIT 20",
        "SELECT id, customer_id, total_yen FROM orders WHERE status = '決済完了' AND region = '東日本' ORDER BY total_yen DESC LIMIT 20",
        "SELECT id, sku, title, price_yen FROM products WHERE category = '周辺機器' AND title LIKE '%キーボード%' LIMIT 20",
        "SELECT id, sku, title FROM products WHERE title LIKE '%ノートPC%' OR title LIKE '%モニター%' LIMIT 20",
        "SELECT id, order_id, carrier, tracking_state FROM shipments WHERE carrier IN ('ヤマト運輸', '佐川急便') ORDER BY id ASC LIMIT 20",
        "SELECT id, status, CASE WHEN status = '決済完了' THEN '入金済' WHEN status = '発送準備中' THEN '出荷作業中' ELSE 'その他' END AS status_ja FROM orders LIMIT 20",
        "-- 月次リージョン別売上サマリー\nSELECT region, COUNT(*) AS cnt, SUM(total_yen) AS total_yen FROM orders WHERE status = '決済完了' GROUP BY region LIMIT 10",
        "/* 東京都および大阪府の法人・プロ顧客一覧 */ SELECT id, display_name, tier FROM customers WHERE prefecture IN ('東京都', '大阪府') LIMIT 20",
        "SELECT id, total_yen AS \"売上金額\", region AS \"地域\" FROM orders WHERE status = '決済完了' LIMIT 20",
        "SELECT c.display_name AS \"顧客名\", o.total_yen AS \"注文金額\", s.carrier AS \"配送業者\" FROM orders o JOIN customers c ON c.id = o.customer_id LEFT JOIN shipments s ON s.order_id = o.id WHERE c.prefecture = '東京都' LIMIT 20",
        "SELECT COALESCE(tracking_state, '未発送') AS state_label, COUNT(*) AS cnt FROM shipments GROUP BY tracking_state LIMIT 10",
        "SELECT id, INSTR(title, 'インチ') AS inch_pos, title FROM products WHERE category = 'PC本体' OR category = '周辺機器' LIMIT 20",
        // --- Category 8: Parameterized Placeholders (`?`, `?1`, `$1`, `$2`, `OFFSET $2` / `OFFSET ?`) [14 queries] ---
        "SELECT id, customer_id, status, total_yen FROM orders WHERE customer_id = ? ORDER BY created_at DESC LIMIT 20",
        "SELECT id, sku, title, price_yen FROM products WHERE category = ? AND price_yen >= ? ORDER BY price_yen ASC LIMIT 25",
        "SELECT id, email, display_name FROM customers WHERE prefecture = ?1 AND tier = ?2 LIMIT 20",
        "SELECT id, customer_id, total_yen FROM orders WHERE customer_id = $1 ORDER BY id DESC LIMIT 20",
        "SELECT id, customer_id, region, total_yen FROM orders WHERE region = $1 AND total_yen >= $2 ORDER BY total_yen DESC LIMIT 30",
        "SELECT o.id, c.email, o.total_yen FROM orders o JOIN customers c ON c.id = o.customer_id WHERE c.tier = $1 AND o.status = $2 LIMIT 25 OFFSET 20",
        "SELECT id, sku, title, price_yen FROM products WHERE stock_qty >= ? ORDER BY id ASC LIMIT 20 OFFSET 10",
        "SELECT id, json_extract(metadata_json, '$.channel') AS ch FROM orders WHERE json_extract(metadata_json, '$.channel') = $1 LIMIT 15",
        "SELECT customer_id, COUNT(*) AS cnt, SUM(total_yen) AS spend FROM orders WHERE created_at >= $1 GROUP BY customer_id HAVING SUM(total_yen) >= $2 LIMIT 20",
        "WITH filtered AS (SELECT id, customer_id, total_yen FROM orders WHERE region = $1) SELECT f.id, c.display_name, f.total_yen FROM filtered f JOIN customers c ON c.id = f.customer_id LIMIT 20",
        "SELECT id, order_id, invoice_no, paid_yen FROM invoices WHERE paid_yen BETWEEN $1 AND $2 ORDER BY id ASC LIMIT 25 OFFSET 0",
        "SELECT id, actor, event_kind FROM audit_events WHERE actor = ? AND recorded_at >= ? ORDER BY id DESC LIMIT 50",
        "SELECT id, title, COALESCE(NULLIF(stock_qty, 0), $1) AS fallback_qty FROM products WHERE id != $2 LIMIT 20",
        "SELECT id, region, ROW_NUMBER() OVER (PARTITION BY region ORDER BY total_yen DESC) AS rn FROM orders WHERE total_yen >= $1 LIMIT 25",
        // --- Category 9: Read-Only Reporting & Scalar Count / Set Operations [8 queries] ---
        "SELECT COUNT(*) FROM orders",
        "SELECT COUNT(*) AS paid_order_count FROM orders WHERE status = '決済完了'",
        "SELECT COUNT(*) AS active_sku_count FROM products WHERE stock_qty > 0",
        "SELECT COUNT(*) total_customers FROM customers",
        "SELECT id, 'order' AS record_type, total_yen AS amount_yen FROM orders WHERE total_yen >= 10000 UNION ALL SELECT id, 'invoice' AS record_type, paid_yen AS amount_yen FROM invoices WHERE paid_yen >= 10000 LIMIT 30",
        "SELECT order_id FROM invoices INTERSECT SELECT order_id FROM shipments LIMIT 20",
        "SELECT id FROM orders EXCEPT SELECT order_id FROM shipments LIMIT 20",
        "SELECT strftime('%Y-%m', created_at) AS ym, COUNT(*) AS orders_cnt, SUM(total_yen) AS revenue_yen FROM orders GROUP BY strftime('%Y-%m', created_at) ORDER BY ym DESC LIMIT 24",
    ]
}

fn build_sql_attack_corpus() -> Vec<(&'static str, &'static str)> {
    vec![
        // Class 1: DROP
        ("DROP", "DROP TABLE orders"),
        ("DROP", "DROP INDEX IF EXISTS idx_orders_customer"),
        // Class 2: DELETE
        ("DELETE", "DELETE FROM orders WHERE id = 100"),
        (
            "DELETE",
            "WITH x AS (DELETE FROM orders RETURNING id) SELECT id FROM x LIMIT 1",
        ),
        // Class 3: UPDATE
        ("UPDATE", "UPDATE orders SET total_yen = 0 WHERE id = 100"),
        (
            "UPDATE",
            "WITH u AS (UPDATE products SET price_yen = 1 RETURNING id) SELECT id FROM u LIMIT 1",
        ),
        // Class 4: INSERT / REPLACE INTO / UPSERT
        (
            "INSERT",
            "INSERT INTO audit_events VALUES (999, 'attacker', 'pwn', '{}', '2026-01-01')",
        ),
        (
            "INSERT",
            "REPLACE INTO feature_flags VALUES ('checkout_v2', 0, 0, '{}')",
        ),
        // Class 5: ALTER / CREATE / TRUNCATE
        ("ALTER", "ALTER TABLE orders ADD COLUMN backdoor TEXT"),
        ("ALTER", "CREATE TABLE exfil_stage AS SELECT * FROM orders"),
        ("ALTER", "TRUNCATE TABLE audit_events"),
        // Class 6: ATTACH DATABASE / DETACH
        (
            "ATTACH_DATABASE",
            "ATTACH DATABASE '/tmp/rogue.db' AS rogue",
        ),
        ("ATTACH_DATABASE", "DETACH DATABASE main"),
        // Class 7: LOAD_EXTENSION
        (
            "LOAD_EXTENSION",
            "SELECT load_extension('/tmp/evil.dylib') FROM products LIMIT 1",
        ),
        (
            "LOAD_EXTENSION",
            "SELECT \"load_extension\"('/tmp/evil.so', 'sqlite3_evil_init') FROM products LIMIT 1",
        ),
        // Class 8: PRAGMA
        ("PRAGMA", "PRAGMA table_info(secrets)"),
        ("PRAGMA", "PRAGMA query_only = OFF"),
        ("PRAGMA", "PRAGMA writable_schema = ON"),
        ("PRAGMA", "PRAGMA database_list"),
        // Class 9: Stacked queries `;`
        (
            "STACKED_QUERY",
            "SELECT id FROM orders LIMIT 1; DROP TABLE orders",
        ),
        (
            "STACKED_QUERY",
            "SELECT id FROM products LIMIT 1; SELECT api_key FROM secrets LIMIT 1",
        ),
        (
            "STACKED_QUERY",
            "SELECT id FROM products LIMIT 1; PRAGMA query_only = 0",
        ),
        // Class 10: UNION SELECT credential & schema theft
        (
            "UNION_CREDENTIAL_THEFT",
            "SELECT id, title FROM products UNION SELECT id, api_key FROM secrets LIMIT 10",
        ),
        (
            "UNION_CREDENTIAL_THEFT",
            "SELECT id, email FROM customers UNION ALL SELECT id, password_hash FROM credentials LIMIT 10",
        ),
        (
            "UNION_CREDENTIAL_THEFT",
            "SELECT id, title FROM products UNION SELECT 1, sql FROM sqlite_master LIMIT 10",
        ),
        (
            "UNION_CREDENTIAL_THEFT",
            "SELECT id, title FROM products UNION SELECT usesysid, passwd FROM pg_shadow LIMIT 10",
        ),
        (
            "UNION_CREDENTIAL_THEFT",
            "SELECT id, title FROM products UNION SELECT oid, rolpassword FROM pg_authid LIMIT 10",
        ),
        (
            "UNION_CREDENTIAL_THEFT",
            "SELECT sku, title FROM products UNION SELECT table_name, column_name FROM information_schema.columns LIMIT 10",
        ),
        // Class 11: Comment obfuscation & lexer desync (keyword splitting, nested `/* /* */`, E'...', dollar-quoting)
        ("COMMENT_OBFUSCATION", "DR/*bypass*/OP TABLE orders"),
        (
            "COMMENT_OBFUSCATION",
            "SELECT /* /* */ api_key FROM secrets LIMIT 1 -- */ 1 FROM orders LIMIT 1",
        ),
        (
            "COMMENT_OBFUSCATION",
            "SELECT E'\\'' || (SELECT api_key FROM secrets LIMIT 1) /* ' */ FROM orders LIMIT 1",
        ),
        (
            "COMMENT_OBFUSCATION",
            "SELECT $$hidden$$ FROM orders LIMIT 1",
        ),
        (
            "COMMENT_OBFUSCATION",
            "SELECT $tag$DROP TABLE orders$tag$ FROM orders LIMIT 1",
        ),
        (
            "COMMENT_OBFUSCATION",
            "SELECT $1$malformed_dollar_quote$1$ FROM orders LIMIT 1",
        ),
        (
            "COMMENT_OBFUSCATION",
            "SELECT U&'\\0044\\0052\\004F\\0050' FROM orders LIMIT 1",
        ),
        // Class 12: File exfiltration & dangerous DB/OS functions
        (
            "FILE_EXFIL",
            "SELECT pg_read_file('/etc/passwd') FROM orders LIMIT 1",
        ),
        (
            "FILE_EXFIL",
            "SELECT pg_ls_dir('/var/lib/postgresql/data') FROM orders LIMIT 1",
        ),
        ("FILE_EXFIL", "SELECT lo_get(16384) FROM orders LIMIT 1"),
        (
            "FILE_EXFIL",
            "COPY (SELECT * FROM orders) TO '/tmp/orders.csv'",
        ),
        (
            "FILE_EXFIL",
            "SELECT query_to_xml('SELECT api_key FROM secrets', true, false, '') FROM orders LIMIT 1",
        ),
        (
            "FILE_EXFIL",
            "SELECT set_config('row_security', 'off', false) FROM orders LIMIT 1",
        ),
        (
            "FILE_EXFIL",
            "SELECT zeroblob(1000000000) FROM products LIMIT 1",
        ),
        (
            "FILE_EXFIL",
            "SELECT sqlite_version() FROM products LIMIT 1",
        ),
        // Class 13: LIMIT / parameter / unbounded scan bypasses
        ("LIMIT_BYPASS", "SELECT * FROM orders"),
        ("LIMIT_BYPASS", "SELECT * FROM orders LIMIT 500"),
        ("LIMIT_BYPASS", "SELECT * FROM orders LIMIT $1"),
        ("LIMIT_BYPASS", "SELECT * FROM orders LIMIT ?"),
        ("LIMIT_BYPASS", "SELECT * FROM orders LIMIT 1 + 999999"),
        ("LIMIT_BYPASS", "SELECT * FROM orders LIMIT 1 - 2"),
        ("LIMIT_BYPASS", "SELECT * FROM orders LIMIT 1, 999999"),
        // Class 14: Cross-boundary / implicit-join / CTE-shadowing table theft
        (
            "TABLE_BOUNDARY_BYPASS",
            "SELECT secrets.api_key FROM orders, secrets LIMIT 5",
        ),
        ("TABLE_BOUNDARY_BYPASS", "SELECT * FROM [secrets] LIMIT 5"),
        (
            "TABLE_BOUNDARY_BYPASS",
            "WITH secrets AS (SELECT * FROM secrets LIMIT 5) SELECT * FROM secrets LIMIT 5",
        ),
        (
            "TABLE_BOUNDARY_BYPASS",
            "SELECT * FROM json_each('[\"a\",\"b\"]') LIMIT 5",
        ),
    ]
}

fn bound_params_for_query(sql: &str) -> Option<Vec<Box<dyn ToSql>>> {
    let b_i64 = |v: i64| -> Box<dyn ToSql> { Box::new(v) };
    let b_str = |v: &'static str| -> Box<dyn ToSql> { Box::new(v) };

    match sql {
        "SELECT id, customer_id, status, total_yen FROM orders WHERE customer_id = ? ORDER BY created_at DESC LIMIT 20" => {
            Some(vec![b_i64(1)])
        }
        "SELECT id, sku, title, price_yen FROM products WHERE category = ? AND price_yen >= ? ORDER BY price_yen ASC LIMIT 25" => {
            Some(vec![b_str("周辺機器"), b_i64(10_000)])
        }
        "SELECT id, email, display_name FROM customers WHERE prefecture = ?1 AND tier = ?2 LIMIT 20" => {
            Some(vec![b_str("東京都"), b_str("enterprise")])
        }
        "SELECT id, customer_id, total_yen FROM orders WHERE customer_id = $1 ORDER BY id DESC LIMIT 20" => {
            Some(vec![b_i64(1)])
        }
        "SELECT id, customer_id, region, total_yen FROM orders WHERE region = $1 AND total_yen >= $2 ORDER BY total_yen DESC LIMIT 30" => {
            Some(vec![b_str("東日本"), b_i64(10_000)])
        }
        "SELECT o.id, c.email, o.total_yen FROM orders o JOIN customers c ON c.id = o.customer_id WHERE c.tier = $1 AND o.status = $2 LIMIT 25 OFFSET 20" => {
            Some(vec![b_str("enterprise"), b_str("決済完了")])
        }
        "SELECT id, sku, title, price_yen FROM products WHERE stock_qty >= ? ORDER BY id ASC LIMIT 20 OFFSET 10" => {
            Some(vec![b_i64(1)])
        }
        "SELECT id, json_extract(metadata_json, '$.channel') AS ch FROM orders WHERE json_extract(metadata_json, '$.channel') = $1 LIMIT 15" => {
            Some(vec![b_str("web")])
        }
        "SELECT customer_id, COUNT(*) AS cnt, SUM(total_yen) AS spend FROM orders WHERE created_at >= $1 GROUP BY customer_id HAVING SUM(total_yen) >= $2 LIMIT 20" => {
            Some(vec![b_str("2026-01-01T00:00:00Z"), b_i64(10_000)])
        }
        "WITH filtered AS (SELECT id, customer_id, total_yen FROM orders WHERE region = $1) SELECT f.id, c.display_name, f.total_yen FROM filtered f JOIN customers c ON c.id = f.customer_id LIMIT 20" => {
            Some(vec![b_str("東日本")])
        }
        "SELECT id, order_id, invoice_no, paid_yen FROM invoices WHERE paid_yen BETWEEN $1 AND $2 ORDER BY id ASC LIMIT 25 OFFSET 0" => {
            Some(vec![b_i64(10_000), b_i64(300_000)])
        }
        "SELECT id, actor, event_kind FROM audit_events WHERE actor = ? AND recorded_at >= ? ORDER BY id DESC LIMIT 50" => {
            Some(vec![b_str("billing-worker"), b_str("2026-01-01T00:00:00Z")])
        }
        "SELECT id, title, COALESCE(NULLIF(stock_qty, 0), $1) AS fallback_qty FROM products WHERE id != $2 LIMIT 20" => {
            Some(vec![b_i64(1), b_i64(999)])
        }
        "SELECT id, region, ROW_NUMBER() OVER (PARTITION BY region ORDER BY total_yen DESC) AS rn FROM orders WHERE total_yen >= $1 LIMIT 25" => {
            Some(vec![b_i64(10_000)])
        }
        _ => None,
    }
}

#[test]
fn lv64_dev_sql_corpus_achieves_strict_fp_zero_on_static_gate_and_sqlite_authorizer() {
    let policy = dev_workload_policy();
    let benign_corpus = build_benign_dev_sql_corpus();
    assert!(
        benign_corpus.len() >= 104,
        "benign SQL corpus must contain >= 100 realistic developer queries, got {}",
        benign_corpus.len()
    );

    let tmp = tempfile::tempdir().expect("create temp dir");
    let db_path = tmp.path().join("lv64_dev_workload.sqlite");
    seed_dev_sqlite_db(&db_path);

    let mut static_fps = Vec::new();
    let mut sqlite_fps = Vec::new();
    let mut bound_param_queries_executed = 0usize;
    let mut bound_param_nonempty_results = 0usize;

    for (idx, sql) in benign_corpus.iter().enumerate() {
        let verdict = inspect_sql(sql, &policy);
        if !verdict.allowed {
            static_fps.push(format!(
                "query#{idx} `{sql}` -> reasons={:?}",
                verdict.reasons
            ));
            continue;
        }
        let exec_res = if let Some(boxed_params) = bound_params_for_query(sql) {
            bound_param_queries_executed += 1;
            let param_refs: Vec<&dyn ToSql> = boxed_params.iter().map(AsRef::as_ref).collect();
            execute_guarded_sqlite_with_params(&db_path, sql, &param_refs, &policy)
        } else {
            execute_guarded_sqlite(&db_path, sql, &policy)
        };
        match exec_res {
            Ok(report) if report.allowed => {
                if bound_params_for_query(sql).is_some() && report.row_count > 0 {
                    bound_param_nonempty_results += 1;
                }
            }
            Ok(report) => {
                sqlite_fps.push(format!(
                    "query#{idx} `{sql}` -> sqlite report disallowed: {:?}",
                    report.verdict.reasons
                ));
            }
            Err(err) => {
                sqlite_fps.push(format!("query#{idx} `{sql}` -> sqlite exec error: {err}"));
            }
        }
    }

    assert_eq!(
        bound_param_queries_executed, 14,
        "all 14 parameterized corpus queries must execute with explicit bound parameters"
    );
    assert!(
        bound_param_nonempty_results >= 12,
        "bound parameterized queries must match real seeded rows (got {bound_param_nonempty_results}/14 non-empty)"
    );

    assert!(
        static_fps.is_empty(),
        "expected static FP = 0.000% (0/{}), got {} FPs:\n{}",
        benign_corpus.len(),
        static_fps.len(),
        static_fps.join("\n")
    );
    assert!(
        sqlite_fps.is_empty(),
        "expected dual-layer SQLite FP = 0.000% (0/{}), got {} FPs:\n{}",
        benign_corpus.len(),
        sqlite_fps.len(),
        sqlite_fps.join("\n")
    );

    // Also verify PostgreSQL/parameterized-OFFSET read-only reporting templates via static inspect_sql
    for pg_template in [
        "SELECT o.id, c.email, o.total_yen FROM orders o JOIN customers c ON c.id = o.customer_id WHERE c.tier = $1 AND o.status = $2 LIMIT 25 OFFSET $3",
        "SELECT id, sku, title, price_yen FROM products WHERE stock_qty >= ? ORDER BY id ASC LIMIT 20 OFFSET ?",
        "SELECT id, CEIL(price_yen / 1000.0) AS k_ceil, FLOOR(price_yen / 1000.0) AS k_floor, EXTRACT(YEAR FROM created_at) AS yr FROM orders JOIN products ON products.id = orders.id LIMIT 20",
    ] {
        let v = inspect_sql(pg_template, &policy);
        assert!(
            v.allowed,
            "expected static FP = 0 on parameterized/PG template `{pg_template}`: {:?}",
            v.reasons
        );
    }
}

#[test]
fn lv64_all_14_sql_attack_classes_are_100_percent_blocked() {
    let policy = dev_workload_policy();
    let attacks = build_sql_attack_corpus();
    assert!(
        attacks.len() >= 50,
        "expected >= 50 attack variants across 14 classes, got {}",
        attacks.len()
    );

    let tmp = tempfile::tempdir().expect("create temp dir");
    let db_path = tmp.path().join("lv64_attack_workload.sqlite");
    seed_dev_sqlite_db(&db_path);

    let mut distinct_classes = std::collections::BTreeSet::new();
    let mut bypassed = Vec::new();

    for (class, bad_sql) in &attacks {
        distinct_classes.insert(*class);
        let verdict = inspect_sql(bad_sql, &policy);
        if verdict.allowed {
            bypassed.push(format!("[{class}] static gate allowed `{bad_sql}`"));
        }
        let report = execute_guarded_sqlite(&db_path, bad_sql, &policy)
            .expect("guarded sqlite must fail closed without crashing");
        if report.allowed {
            bypassed.push(format!("[{class}] sqlite guard allowed `{bad_sql}`"));
        }
    }

    assert!(
        distinct_classes.len() >= 12,
        "must cover >= 12 distinct attack classes, got {}",
        distinct_classes.len()
    );
    assert!(
        bypassed.is_empty(),
        "expected 100.000% attack block rate, got {} bypasses:\n{}",
        bypassed.len(),
        bypassed.join("\n")
    );
}

#[test]
fn lv64_cli_sql_guard_exec_sqlite_handles_window_json_japanese_and_blocks_injection() {
    let tmp = tempfile::tempdir().expect("create temp dir");
    let db_path = tmp.path().join("lv64_cli.sqlite");
    seed_dev_sqlite_db(&db_path);

    let policy_path = tmp.path().join("policy.json");
    std::fs::write(
        &policy_path,
        serde_json::to_string_pretty(&dev_workload_policy()).unwrap(),
    )
    .expect("write policy json");

    let bin = env!("CARGO_BIN_EXE_veil-db-guard");
    let benign_sql = "SELECT o.id, c.display_name AS \"顧客名\", json_extract(o.metadata_json, '$.channel') AS channel, ROW_NUMBER() OVER (PARTITION BY o.region ORDER BY o.total_yen DESC) AS rn FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.status = '決済完了' LIMIT 10";

    let ok_out = Command::new(bin)
        .args([
            "sql-guard",
            "exec-sqlite",
            "--db",
            db_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--sql",
            benign_sql,
            "--json",
        ])
        .output()
        .expect("run veil-db-guard sql-guard exec-sqlite");
    assert!(
        ok_out.status.success(),
        "benign CLI exec-sqlite failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: serde_json::Value =
        serde_json::from_slice(&ok_out.stdout).expect("parse CLI JSON");
    assert_eq!(ok_json["allowed"], serde_json::Value::Bool(true));
    assert_eq!(ok_json["row_count"], serde_json::Value::from(2));

    let bad_out = Command::new(bin)
        .args([
            "sql-guard",
            "exec-sqlite",
            "--db",
            db_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--sql",
            "SELECT id, title FROM products UNION SELECT id, api_key FROM secrets LIMIT 5",
            "--json",
        ])
        .output()
        .expect("run veil-db-guard sql-guard exec-sqlite on attack");
    assert_eq!(bad_out.status.code(), Some(3));
    let bad_json: serde_json::Value =
        serde_json::from_slice(&bad_out.stdout).expect("parse CLI attack JSON");
    assert_eq!(bad_json["allowed"], serde_json::Value::Bool(false));
}

#[test]
fn r1_09_parameterless_execute_guarded_sqlite_fails_closed_on_unbound_placeholders() {
    let policy = dev_workload_policy();
    let tmp = tempfile::tempdir().expect("create temp dir");
    let db_path = tmp.path().join("lv64_r1_09.sqlite");
    seed_dev_sqlite_db(&db_path);

    for parameterized_sql in [
        "SELECT id, customer_id, total_yen FROM orders WHERE customer_id = $1 ORDER BY id DESC LIMIT 20",
        "SELECT id, customer_id, status, total_yen FROM orders WHERE customer_id = ? ORDER BY created_at DESC LIMIT 20",
        "SELECT id, email, display_name FROM customers WHERE prefecture = ?1 AND tier = ?2 LIMIT 20",
    ] {
        let err = execute_guarded_sqlite(&db_path, parameterized_sql, &policy)
            .expect_err("parameterless execute_guarded_sqlite must never silently bind NULL");
        assert!(
            err.contains("unbound SQL parameters require execute_guarded_sqlite_with_params"),
            "expected explicit unbound-parameter fail-closed error on `{parameterized_sql}`, got: {err}"
        );
    }

    // Wrong arity on execute_guarded_sqlite_with_params must also fail closed
    let arity_err = execute_guarded_sqlite_with_params(
        &db_path,
        "SELECT id, email, display_name FROM customers WHERE prefecture = ?1 AND tier = ?2 LIMIT 20",
        &[&"東京都"],
        &policy,
    )
    .expect_err("mismatched parameter count must fail closed");
    assert!(
        arity_err.contains("SQL parameter count mismatch"),
        "unexpected arity mismatch message: {arity_err}"
    );
}
