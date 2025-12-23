<?php
require_once __DIR__ . "/../_auth.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success"=>false, "message"=>"Method not allowed"]);
}

$in = readJsonBody();

if (empty($in["organisation_id"])) {
  respond(400, ["success"=>false, "message"=>"Missing field: organisation_id"]);
}

$orgId = (int)$in["organisation_id"];

// Only allow updates for active orgs
$chk = $pdo->prepare("SELECT id FROM organisation_licenses WHERE id = ? AND is_active = 1 LIMIT 1");
$chk->execute([$orgId]);
if (!$chk->fetch()) {
  respond(404, ["success"=>false, "message"=>"Organisation not found or inactive"]);
}

$fields = [];
$params = [];

if (array_key_exists("organisation", $in)) {
  $fields[] = "organisation = ?";
  $params[] = trim((string)$in["organisation"]);
}

if (array_key_exists("organisation_type", $in)) {
  $type = strtolower(trim((string)$in["organisation_type"]));
  if (!in_array($type, ["school", "corporate"], true)) {
    respond(400, ["success"=>false, "message"=>"organisation_type must be school or corporate"]);
  }
  $fields[] = "organisation_type = ?";
  $params[] = $type;
}

if (array_key_exists("address", $in)) {
  $fields[] = "address = ?";
  $params[] = trim((string)$in["address"]);
}

if (array_key_exists("license", $in)) {
  $fields[] = "license = ?";
  $params[] = trim((string)$in["license"]);
}

if (array_key_exists("start_date", $in)) {
  $fields[] = "start_date = ?";
  $params[] = $in["start_date"] ?: null;
}

if (array_key_exists("expiry", $in)) {
  $fields[] = "expiry = ?";
  $params[] = $in["expiry"] ?: null;
}

if (array_key_exists("assigned_licenses", $in)) {
  $assigned = (int)$in["assigned_licenses"];
  if ($assigned < 0) {
    respond(400, ["success"=>false, "message"=>"assigned_licenses cannot be negative"]);
  }
  $fields[] = "assigned_licenses = ?";
  $params[] = $assigned;
}

if (count($fields) === 0) {
  respond(400, ["success"=>false, "message"=>"No fields to update"]);
}

$params[] = $orgId;

$sql = "UPDATE organisation_licenses SET " . implode(", ", $fields) . " WHERE id = ?";
$pdo->prepare($sql)->execute($params);

respond(200, [
  "success"=>true,
  "message"=>"Organisation updated successfully",
  "data"=>["organisation_id"=>$orgId]
]);
