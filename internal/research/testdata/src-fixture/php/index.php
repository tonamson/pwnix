<?php
use Monolog\Logger;

class Controller {
    public function show($id) {
        $db->query("SELECT * FROM users WHERE id = " . $id);
        return $id;
    }
}

function renderProfile($name) {
    return shell_exec("echo " . $name);
}

function legacyHash($value) {
    return md5($value);
}

Route::get('/profile', 'Controller@show')->middleware('auth');
Route::post('/items', [ItemController::class, 'store']);
