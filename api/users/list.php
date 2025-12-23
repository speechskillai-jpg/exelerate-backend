<?php
require_once __DIR__ . "/../_auth.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator", "principal", "teacher"]);

if ($_SERVER["REQUEST_METHOD"] !== "GET") {
  respond(405, ["success"=>false, "message"=>"Method not allowed"]);
}

$page = isset($_GET["page"]) ? (int)$_GET["page"] : 1;
$perPage = isset($_GET["per_page"]) ? (int)$_GET["per_page"] : 20;
$search = isset($_GET["search"]) ? trim((string)$_GET["search"]) : "";
$roleFilter = isset($_GET["role"]) ? strtolower(trim((string)$_GET["role"])) : "";

if ($page < 1) $page = 1;
if ($perPage < 1) $perPage = 20;
if ($perPage > 100) $perPage = 100;
$offset = ($page - 1) * $perPage;

$allowedRoles = ["administrator", "principal", "teacher", "student"];

$where = ["u.is_active = 1"];
$params = [];

/* ------------------------
   SCOPE RULES
------------------------ */

if ($actor["role"] === "administrator") {
  // Admin can see all users (all organisations)
  // No extra restriction here.
}

if ($actor["role"] === "principal") {
  // Principal sees only teachers + students of same organisation (NO principals)
  if ($actor["organisation_id"] === null) {
    respond(400, ["success"=>false, "message"=>"Your account has no organisation_id"]);
  }
  $where[] = "u.organisation_id = ?";
  $params[] = (int)$actor["organisation_id"];
  $where[] = "u.role IN ('teacher','student')";
}

if ($actor["role"] === "teacher") {
  // Teacher sees only students of her class(es)
  if ($actor["organisation_id"] === null) {
    respond(400, ["success"=>false, "message"=>"Your account has no organisation_id"]);
  }

  $teacherClasses = json_decode($actor["class"] ?? "[]", true);
  if (!is_array($teacherClasses) || empty($teacherClasses)) {
    // teacher has no assigned class → show empty list
    respond(200, [
      "success"=>true,
      "pagination"=>["page"=>$page,"per_page"=>$perPage,"total"=>0,"total_pages"=>0],
      "data"=>[]
    ]);
  }

  $where[] = "u.organisation_id = ?";
  $params[] = (int)$actor["organisation_id"];
  $where[] = "u.role = 'student'";

  // Match students whose class array overlaps teacher's class array
  // Stored as JSON in `class` field. We use JSON_CONTAINS for each teacher class.
  $classConds = [];
  foreach ($teacherClasses as $c) {
    $classConds[] = "JSON_CONTAINS(u.class, ?, '$')";
    $params[] = json_encode($c, JSON_UNESCAPED_UNICODE);
  }
  $where[] = "(" . implode(" OR ", $classConds) . ")";
}

/* ------------------------
   OPTIONAL FILTERS
------------------------ */

// role filter (admin + principal only; teacher cannot change it)
if ($roleFilter !== "") {
  if (!in_array($roleFilter, $allowedRoles, true)) {
    respond(400, ["success"=>false, "message"=>"Invalid role filter"]);
  }

  if ($actor["role"] === "teacher" && $roleFilter !== "student") {
    respond(403, ["success"=>false, "message"=>"Teachers can list students only"]);
  }

  // Principal can only see teacher/student anyway
  if ($actor["role"] === "principal" && !in_array($roleFilter, ["teacher","student"], true)) {
    respond(403, ["success"=>false, "message"=>"Principals can list only teachers and students"]);
  }

  $where[] = "u.role = ?";
  $params[] = $roleFilter;
}

// search filter
if ($search !== "") {
  $where[] = "(u.first_name LIKE ? OR u.last_name LIKE ? OR u.email LIKE ?)";
  $like = "%" . $search . "%";
  array_push($params, $like, $like, $like);
}

$whereSql = "WHERE " . implode(" AND ", $where);

/* ------------------------
   COUNT
------------------------ */
$countSql = "SELECT COUNT(*) FROM users u $whereSql";
$countStmt = $pdo->prepare($countSql);
$countStmt->execute($params);
$total = (int)$countStmt->fetchColumn();

/* ------------------------
   LIST (PAGINATED)
------------------------ */
$listSql = "
  SELECT
    u.id, u.first_name, u.last_name, u.email,
    u.role, u.class, u.organisation_id, u.created_at
  FROM users u
  $whereSql
  ORDER BY u.created_at DESC
  LIMIT $perPage OFFSET $offset
";
$listStmt = $pdo->prepare($listSql);
$listStmt->execute($params);
$rows = $listStmt->fetchAll();

foreach ($rows as &$r) {
  $r["id"] = (int)$r["id"];
  $r["organisation_id"] = $r["organisation_id"] !== null ? (int)$r["organisation_id"] : null;
  $r["class"] = $r["class"] ? json_decode($r["class"], true) : null;
}
unset($r);

respond(200, [
  "success"=>true,
  "pagination"=>[
    "page"=>$page,
    "per_page"=>$perPage,
    "total"=>$total,
    "total_pages"=>($perPage > 0) ? (int)ceil($total / $perPage) : 0
  ],
  "data"=>$rows
]);
