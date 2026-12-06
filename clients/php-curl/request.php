<?php
// One HTTPS request with the curl extension of PHP. Exit 0 only for an HTTP answer.
$curl = curl_version();
echo "client: PHP curl " . PHP_VERSION . " (libcurl " . $curl["version"] . "); tls: " . $curl["ssl_version"] . "\n";
$handle = curl_init(getenv("PQTK_URL") . "/" . getenv("PQTK_REQUEST_ID"));
curl_setopt_array($handle, [
    CURLOPT_CAINFO => getenv("PQTK_CA_FILE"),
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 15,
]);
if (getenv("PQTK_PQ") === "on") {
    // The PQ setting: an explicit group list.
    curl_setopt($handle, CURLOPT_SSL_EC_CURVES, "X25519MLKEM768:SecP384r1MLKEM1024");
}
if (curl_exec($handle) === false) {
    echo "error: " . curl_error($handle) . "\n";
    exit(1);
}
echo "http status: " . curl_getinfo($handle, CURLINFO_RESPONSE_CODE) . "\n";
