use std::fmt;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

pub struct Laps {
    began: Instant,
    run: Mutex<Run>,
}

struct Run {
    last: Instant,
    said: Vec<String>,
}

impl Laps {
    pub fn begin() -> Self {
        let began = Instant::now();
        Self {
            began,
            run: Mutex::new(Run {
                last: began,
                said: Vec::new(),
            }),
        }
    }

    pub fn lap(&self, what: &str) {
        let now = Instant::now();
        let mut run = self.run.lock().unwrap();
        let took = now - run.last;
        run.last = now;
        run.said.push(said(what, took));
    }

    pub async fn beside<T>(&self, what: &str, work: impl Future<Output = T>) -> T {
        let began = Instant::now();
        let done = work.await;
        let line = format!("~{}", said(what, began.elapsed()));
        self.run.lock().unwrap().said.push(line);
        done
    }
}

fn said(what: &str, took: Duration) -> String {
    format!("{what}={}", took.as_millis())
}

impl fmt::Display for Laps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for one in &self.run.lock().unwrap().said {
            write!(f, "{one} ")?;
        }
        write!(f, "all={}", self.began.elapsed().as_millis())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn it_names_what_ran_after_and_what_ran_beside_another() {
        let laps = Laps::begin();
        tokio::time::sleep(Duration::from_millis(5)).await;
        laps.lap("row");
        tokio::join!(
            laps.beside("chain", tokio::time::sleep(Duration::from_millis(20))),
            laps.beside("keys", tokio::time::sleep(Duration::from_millis(12))),
        );
        laps.lap("checks");
        assert_eq!(laps.to_string(), "row=5 ~keys=12 ~chain=20 checks=20 all=25");
    }
}
