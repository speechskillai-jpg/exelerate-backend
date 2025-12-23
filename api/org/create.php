<?php
require_once __DIR__ . "/../_auth.php";

$user = requireAuth($pdo);
requireRole($user, ["administrator"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success"=>false, "message"=>"Method not allowed"]);
}

$in = readJsonBody();

// Required fields
$required = ["organisation", "organisation_type", "address"];
foreach ($required as $f) {
  if (!isset($in[$f]) || trim((string)$in[$f]) === "") {
    respond(400, ["success"=>false, "message"=>"Missing field: $f"]);
  }
}

$org = trim((string)$in["organisation"]);
$type = strtolower(trim((string)$in["organisation_type"]));
$address = trim((string)$in["address"]);

$license = isset($in["license"]) && trim((string)$in["license"]) !== "" ? trim((string)$in["license"]) : "speechskills";
$start = isset($in["start_date"]) && $in["start_date"] !== "" ? (string)$in["start_date"] : null;
$expiry = isset($in["expiry"]) && $in["expiry"] !== "" ? (string)$in["expiry"] : null;
$assigned = isset($in["assigned_licenses"]) ? (int)$in["assigned_licenses"] : 0;

if (!in_array($type, ["school", "corporate"], true)) {
  respond(400, ["success"=>false, "message"=>"organisation_type must be school or corporate"]);
}

if ($assigned < 0) {
  respond(400, ["success"=>false, "message"=>"assigned_licenses cannot be negative"]);
}

// Validate dates
function isValidDate($d): bool {
  if ($d === null) return true;
  $dt = DateTime::createFromFormat('Y-m-d', $d);
  return $dt && $dt->format('Y-m-d') === $d;
}

if (!isValidDate($start)) respond(400, ["success"=>false, "message"=>"start_date must be YYYY-MM-DD"]);
if (!isValidDate($expiry)) respond(400, ["success"=>false, "message"=>"expiry must be YYYY-MM-DD"]);

if ($start !== null && $expiry !== null && strtotime($expiry) < strtotime($start)) {
  respond(400, ["success"=>false, "message"=>"expiry cannot be before start_date"]);
}

$stmt = $pdo->prepare("
  INSERT INTO organisation_licenses
    (organisation, organisation_type, address, license, start_date, expiry, assigned_licenses, is_active)
  VALUES
    (?, ?, ?, ?, ?, ?, ?, 1)
");
$stmt->execute([$org, $type, $address, $license, $start, $expiry, $assigned]);

$orgId = (int)$pdo->lastInsertId();

respond(201, [
  "success"=>true,
  "message"=>"Organisation registered",
  "data"=>["organisation_id"=>$orgId]
]);
