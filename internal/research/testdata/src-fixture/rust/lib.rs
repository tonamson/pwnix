use std::fs::File;

pub struct Config {
    pub name: String,
}

const DEFAULT_PORT: u16 = 8080;

pub fn read_file(path: &str) -> String {
    let _file = File::open(path);
    format!("{}", path)
}

impl Config {
    pub fn load(&self) -> String {
        read_file(&self.name)
    }
}
