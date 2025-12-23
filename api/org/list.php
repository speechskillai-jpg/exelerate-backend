<?php
require_once __DIR__ . "/../_auth.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator"]);

if ($_SERVER["REQUEST_METHOD"] !== "GET") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

$page = isset($_GET["page"]) ? (int)$_GET["page"] : 1;
$perPage = isset($_GET["per_page"]) ? (int)$_GET["per_page"] : 20;
$search = isset($_GET["search"]) ? trim((string)$_GET["search"]) : "";
$isActive = isset($_GET["is_active"]) ? trim((string)$_GET["is_active"]) : ""; // "1" or "0" or empty

if ($page < 1) $page = 1;
if ($perPage < 1) $perPage = 20;
if ($perPage > 100) $perPage = 100;

$offset = ($page - 1) * $perPage;

$where = [];
$params = [];

// Filter active/inactive if provided
if ($isActive !== "") {
  if ($isActive !== "0" && $isActive !== "1") {
    respond(400, ["success" => false, "message" => "is_active must be 0 or 1"]);
  }
  $where[] = "is_active = ?";
  $params[] = (int)$isActive;
}

// Search
if ($search !== "") {
  $where[] = "(organisation LIKE ? OR address LIKE ?)";
  $like = "%" . $search . "%";
  $params[] = $like;
  $params[] = $like;
}

$whereSql = "";
if (count($where) > 0) {
  $whereSql = "WHERE " . implode(" AND ", $where);
}

// Count
$countStmt = $pdo->prepare("SELECT COUNT(*) FROM organisation_licenses $whereSql");
$countStmt->execute($params);
$total = (int)$countStmt->fetchColumn();

// List
$sql = "
  SELECT
    id,
    organisation,
    organisation_type,
    address,
    license,
    start_date,
    expiry,
    assigned_licenses,
    is_active,
    created_at,
    updated_at
  FROM organisation_licenses
  $whereSql
  ORDER BY created_at DESC
  LIMIT $perPage OFFSET $offset
";
$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$rows = $stmt->fetchAll();

foreach ($rows as &$r) {
  $r["id"] = (int)$r["id"];
  $r["assigned_licenses"] = (int)$r["assigned_licenses"];
  $r["is_active"] = (int)$r["is_active"];
}
unset($r);

respond(200, [
  "success" => true,
  "pagination" => [
    "page" => $page,
    "per_page" => $perPage,
    "total" => $total,
    "total_pages" => ($perPage > 0) ? (int)ceil($total / $perPage) : 0
  ],
  "filters" => [
    "search" => $search,
    "is_active" => ($isActive === "" ? null : (int)$isActive)
  ],
  "data" => $rows
]);
