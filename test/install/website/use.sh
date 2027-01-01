# What the owner of a small website does in a browser, with curl.
set -euo pipefail
trap 'echo "stopped at line $LINENO"' ERR
site=http://shop.example jar=/tmp/jar page=/tmp/page
get() { curl -fsS -L -b $jar -c $jar -o $page "$site$1" "${@:2}"; }
nonce() { # name of the field
  grep -o "name=\"$1\" value=\"[0-9a-f]*\"" $page | head -1 | sed 's/.*value="//; s/"//'
}
get '/wp-admin/install.php?step=2' --data-urlencode 'weblog_title=Shop' --data 'user_name=maya&admin_password=Correct-Horse-7&admin_password2=Correct-Horse-7&admin_email=maya@shop.example&blog_public=0&Submit=x'
grep -q 'Success' $page
for i in 1 2 3; do get "/?p=1&n=$i"; get "/?s=select+a+union+rep"; done
curl -sS -o /dev/null "$site/missing.png"
get /wp-login.php
curl -sS -o /dev/null -b $jar -c $jar --data 'log=maya&pwd=Wrong&wp-submit=x&testcookie=1' "$site/wp-login.php"
get /wp-login.php --data 'log=maya&pwd=Correct-Horse-7&wp-submit=x&testcookie=1'
get /wp-admin/
grep -q 'Dashboard' $page
# A picture
printf 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==' | base64 -d >/tmp/picture.png
get /wp-admin/media-new.php
get /wp-admin/media-new.php -F "_wpnonce=$(nonce _wpnonce)" -F post_id=0 -F html-upload=Upload -F 'async-upload=@/tmp/picture.png;type=image/png'
find /var/www/html/wp-content/uploads -name 'picture*.png' | grep -q .
# A plugin
get '/wp-admin/plugin-install.php?tab=upload'
get '/wp-admin/update.php?action=upload-plugin' -F "_wpnonce=$(nonce _wpnonce)" -F "pluginzip=@$HOME/classic-editor.1.7.0.zip" -F install-plugin-submit=x
[ -e /var/www/html/wp-content/plugins/classic-editor/classic-editor.php ]
# A new post, and a mail for a forgotten password
get /wp-admin/post-new.php
curl -sS -o /dev/null --data 'user_login=maya&wp-submit=x' "$site/wp-login.php?action=lostpassword"
get /
# The mail has to leave WordPress, or the test wouldn't see what PHP starts for it.
sudo grep -q 'maya@shop.example' /var/log/exim4/mainlog
echo "installed WordPress, logged in, uploaded a picture, installed a plugin, forgot a password"
