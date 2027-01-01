<?php
// Made to be broken into, for a test in a machine that nobody else can reach. Never put it on a real server.
if (isset($_GET['host'])) { echo '<pre>', shell_exec('ping -c 1 -W 1 ' . $_GET['host']), '</pre>'; }
if (isset($_POST['host'])) { echo '<pre>', shell_exec('ping -c 1 -W 1 ' . $_POST['host']), '</pre>'; }
if (isset($_FILES['file'])) { @mkdir('uploads'); move_uploaded_file($_FILES['file']['tmp_name'], 'uploads/' . basename($_FILES['file']['name'])); echo 'saved'; }
