#[cfg(any(target_os = "linux", target_os = "macos"))]
mod trial {
    use std::error::Error;

    use wslib_label::ptouch::usb::{self, UsbPrinter};
    use wslib_label::{Cut, Label, Printer, Qr, Text, TextHeight, compose};

    const USAGE: &str = "usage: print <serial> <text> [--chain] [--eject] [--qr <data>]";
    const GAP_DOTS: usize = 8;
    const QUIET_ZONE_MODULES: u8 = 2;

    pub async fn run() -> Result<(), Box<dyn Error>> {
        let mut words = Vec::new();
        let mut cut = Cut::Each;
        let mut eject = false;
        let mut code = None;
        let mut arguments = std::env::args().skip(1);
        while let Some(argument) = arguments.next() {
            match argument.as_str() {
                "--chain" => cut = Cut::Chain,
                "--eject" => eject = true,
                "--qr" => code = Some(arguments.next().ok_or(USAGE)?),
                _ => words.push(argument),
            }
        }
        let [serial, text] = words.as_slice() else {
            println!("{USAGE}");
            for printer in usb::printers()? {
                println!("{printer:?}");
            }
            return Ok(());
        };

        let mut printer = UsbPrinter::new(serial.as_str());
        let media = printer.media().await?;
        println!("{media:?}");

        let mut label = Label::new().text(Text::new(text.as_str(), TextHeight::Fill));
        if let Some(data) = code {
            label = label
                .gap(GAP_DOTS)
                .qr(Qr::new(data).with_quiet_zone(QUIET_ZONE_MODULES));
        }
        let raster = compose(&label, media)?;
        println!("{} dots long", raster.length());

        let printed = printer
            .print(&raster, cut, &mut |phase| println!("{phase:?}"))
            .await?;
        println!("{printed:?}");
        if eject {
            printer
                .eject(&mut |phase| println!("eject {phase:?}"))
                .await?;
            println!("ejected");
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    trial::run().await
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {}
