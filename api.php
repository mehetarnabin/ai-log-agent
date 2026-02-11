<?php
header('Content-Type: application/json');
$reportsDir = 'reports';
$files = [];

if (is_dir($reportsDir)) {
    $scanned = scandir($reportsDir);
    foreach ($scanned as $file) {
        if (strpos($file, '.json') !== false) {
            $files[] = $file;
        }
    }
}

// Return files sorted by name descending (newest timestamp first usually)
rsort($files);
echo json_encode($files);
?>
