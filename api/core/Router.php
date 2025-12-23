<?php

class Router {

    public function handle() {
        $uri = trim(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/');

        $uri = str_replace('api/', '', $uri);

        switch ($uri) {
            case 'ping':
                echo json_encode(["status" => "API working"]);
                break;

            default:
                http_response_code(404);
                echo json_encode(["error" => "Endpoint not found"]);
        }
    }
}
