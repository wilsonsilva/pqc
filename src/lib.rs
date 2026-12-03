//! pqc checks that this Mac uses post-quantum key exchange where it can. The library holds the
//! checks and fixes; the binary (`main.rs`) is the menu-bar app and CLI around them.

pub mod checks;
pub mod fix;
pub mod settings;
pub mod system;
