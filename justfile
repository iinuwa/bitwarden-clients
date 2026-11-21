set guards

[working-directory: "apps/desktop"]
[arg("profile", long="profile", pattern="debug|release")]
build-linux profile="debug": (build-native profile)
  npm run {{ if profile == "release" { "build" } else { "build:dev" } }}

  npm run pack:dir

[working-directory: "apps/desktop"]
[arg("profile", long="profile", pattern="debug|release")]
build-native profile:
  npm run build-native -- {{ if profile == "release" { "--release" } else { "" } }}
