# Makes the account that owns Homebrew the owner of the apps that Homebrew
# manages, so that HQ can update them without a password. For bash and zsh:
#   source scripts/own-brew-apps.sh
#   own_brew_apps           lists the apps another account owns; changes nothing
#   own_brew_apps change    changes the owner of those apps; asks for sudo
# Left out: casks with an installer package, App Store copies, links, and apps
# that Homebrew does not manage. The functions hold no comments, because an
# interactive zsh does not take them in pasted text.
brew_apps_not_mine() {
  brew info --json=v2 --cask --installed | /usr/bin/ruby -rjson -retc -e '
    JSON.parse(STDIN.read)["casks"].each do |cask|
      parts = cask["artifacts"]
      next if parts.any? { |a| a["pkg"] || a["installer"] }
      parts.select { |a| a["app"] }.each do |a|
        name = [a["target"], *a["app"].grep(Hash).map { |h| h["target"] }].compact.first
        app = File.expand_path(name || File.basename(a["app"].first), "/Applications")
        next unless File.lstat(app).directory? rescue next
        next if File.exist?("#{app}/Contents/_MASReceipt")
        other = IO.popen(["/usr/bin/find", app, "!", "-uid", Process.uid.to_s, "-print", "-quit"], &:gets)
        next unless other
        uid = File.lstat(other.chomp).uid
        puts "#{Etc.getpwuid(uid).name rescue uid}\t#{app}"
      end
    end'
}
own_brew_apps() (
  cd / || return
  list="$(brew_apps_not_mine)" || return
  if [ -z "$list" ]; then echo "$(id -un) owns every app that Homebrew manages here."; return; fi
  if [ "${1-}" != change ]; then printf '%s\n' "$list"; return; fi
  printf '%s\n' "$list" | cut -f2 | sudo /bin/sh -c '
    while IFS= read -r app; do
      odd="$(/usr/bin/find "$app" -type f \( -links +1 -o -perm -4000 -o -perm -2000 \) -print -quit)"
      if [ -n "$odd" ]; then echo "skipped $app, because of $odd"; continue; fi
      if /usr/sbin/chown -RhPx "$1" "$app"; then echo "changed $app"; else echo "FAILED $app"; fi
    done' sh "$(id -un)"
)
