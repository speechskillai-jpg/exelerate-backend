<?php
require_once __DIR__ . "/../_auth.php";

$actor = requireAuth($pdo);

// Only administrator and principal can access
requireRole($actor, ["administrator", "principal"]);

if ($_SERVER["REQUEST_METHOD"] !== "GET") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

// Read ID from query string
$idParam = $_GET["id"] ?? "";
$idParam = is_string($idParam) ? trim($idParam) : "";

// Allow /get.php?id=me for principal
if ($idParam === "" || $idParam === "me") {
  if ($actor["role"] !== "principal") {
    respond(400, ["success" => false, "message" => "Missing id parameter"]);
  }
  if (empty($actor["organisation_id"])) {
    respond(400, ["success" => false, "message" => "Your account has no organisation_id"]);
  }
  $orgId = (int)$actor["organisation_id"];
} else {
  if (!ctype_digit($idParam)) {
    respond(400, ["success" => false, "message" => "Invalid organisation id"]);
  }
  $orgId = (int)$idParam;
}

// Fetch organisation
$stmt = $pdo->prepare("
  SELECT id, organisation, organisation_type, address, license, start_date, expiry,
         assigned_licenses, is_active, created_at, updated_at
  FROM organisation_licenses
  WHERE id = ?
  LIMIT 1
");
$stmt->execute([$orgId]);
$org = $stmt->fetch();

if (!$org) {
  respond(404, ["success" => false, "message" => "Organisation not found"]);
}

// Principal can only access their own organisation
if ($actor["role"] === "principal") {
  if ((int)$actor["organisation_id"] !== (int)$org["id"]) {
    respond(403, ["success" => false, "message" => "Forbidden"]);
  }
}

respond(200, [
  "success" => true,
  "data" => [
    "id" => (int)$org["id"],
    "organisation" => $org["organisation"],
    "organisation_type" => $org["organisation_type"],
    "address" => $org["address"],
    "license" => $org["license"],
    "start_date" => $org["start_date"],
    "expiry" => $org["expiry"],
    "assigned_licenses" => (int)$org["assigned_licenses"],
    "is_active" => isset($org["is_active"]) ? (int)$org["is_active"] : 1,
    "created_at" => $org["created_at"] ?? null,
    "updated_at" => $org["updated_at"] ?? null
  ]
]);
