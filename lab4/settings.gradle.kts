rootProject.name = "lab3"
include(":tombTitkosito")
project(":tombTitkosito").projectDir = file("../tombTitkosito")
include("keyServer")
include("clientA")
include("proxy")
include("ca")